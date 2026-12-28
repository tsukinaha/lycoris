//! Apple Music 账户认证（纯 Rust GrandSlam SRP + 2FA + Store 会话，以及 Token 快捷登录）。
//! 凭据安全存储于 `$XDG_DATA_HOME/lycoris/auth-state.json`（0600），并自动兼容导入 `amdc`。

use std::time::Duration;

use anyhow::Context as _;
use gpui::{prelude::*, *};
use gpui_component::button::{Button, ButtonVariants as _};
use gpui_component::input::{Input, InputEvent, InputState};
use gpui_component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_component::{ActiveTheme as _, Disableable as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use lycoris_api::{
    AnisetteServer, AppleAccountSummary, CredentialSession, DEFAULT_ANISETTE_SERVER_URL,
    LoginEvent, LoginPromptChannel, ProtocolClient, UserProfile, default_anisette_servers,
    fetch_anisette_servers, run_apple_id_login, run_token_login,
};
use tokio::sync::mpsc;

use crate::credentials::CredentialStore;
use crate::design::{ButtonLabel as _, TEXT_BASE, TEXT_SM, TEXT_XS, text_scale};
use crate::icons::lyrune_icon;
use crate::runtime::RUNTIME;

use super::LyruneView;
use super::navigation::{MainContent, PageResourceCache};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AccountState {
    Restoring,
    SignedOut,
    SigningIn,
    SignedIn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoginMethod {
    AppleId,
    MusicToken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoginStep {
    Credentials,
    TwoFa { push_status: u16 },
    StoreCredentials,
}

struct LoginInputs {
    apple_id: Entity<InputState>,
    password: Entity<InputState>,
    two_fa_code: Entity<InputState>,
    store_apple_id: Entity<InputState>,
    store_password: Entity<InputState>,
    music_token: Entity<InputState>,
}

impl LoginInputs {
    fn new(existing: Option<&LoginInputs>, window: &mut Window, cx: &mut App) -> Self {
        let apple_id_val = existing
            .map(|i| i.apple_id.read(cx).value().to_string())
            .unwrap_or_default();
        let password_val = existing
            .map(|i| i.password.read(cx).value().to_string())
            .unwrap_or_default();
        let two_fa_val = existing
            .map(|i| i.two_fa_code.read(cx).value().to_string())
            .unwrap_or_default();
        let store_id_val = existing
            .map(|i| i.store_apple_id.read(cx).value().to_string())
            .unwrap_or_default();
        let store_pw_val = existing
            .map(|i| i.store_password.read(cx).value().to_string())
            .unwrap_or_default();
        let token_val = existing
            .map(|i| i.music_token.read(cx).value().to_string())
            .unwrap_or_default();
        Self {
            apple_id: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Apple ID 邮箱")
                    .default_value(apple_id_val)
            }),
            password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("Apple ID 密码")
                    .masked(true)
                    .default_value(password_val)
            }),
            two_fa_code: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("输入受信任设备收到的 6 位验证码")
                    .default_value(two_fa_val)
            }),
            store_apple_id: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("媒体与购买项目 Apple ID（可选）")
                    .default_value(store_id_val)
            }),
            store_password: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("媒体与购买项目密码")
                    .masked(true)
                    .default_value(store_pw_val)
            }),
            music_token: cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder("粘贴来自 music.apple.com 的 media-user-token")
                    .default_value(token_val)
            }),
        }
    }
}

// 实体随应用存活；关闭窗口不会中断凭据监听或把登录任务交给页面视图。
pub(super) struct Account {
    pub(super) state: AccountState,
    pub(super) credential: Option<CredentialSession>,
    pub(super) profile: Option<UserProfile>,
    generation: u64,
    message: String,
    client: Option<ProtocolClient>,
    login_method: LoginMethod,
    login_step: LoginStep,
    anisette_servers: Vec<AnisetteServer>,
    selected_anisette_url: String,
    anisette_loading: bool,
    prompt_channel: Option<LoginPromptChannel>,
    inputs: Option<LoginInputs>,
    _window_subscriptions: Vec<Subscription>,
    login_task: Option<tokio::task::AbortHandle>,
}

impl Default for Account {
    fn default() -> Self {
        let anisette_servers = default_anisette_servers();
        let selected_anisette_url = anisette_servers
            .first()
            .map(|server| server.address.clone())
            .unwrap_or_else(|| DEFAULT_ANISETTE_SERVER_URL.to_owned());
        Self {
            state: AccountState::Restoring,
            credential: None,
            profile: None,
            generation: 0,
            message: "正在读取已保存的 Apple Music 会话…".to_owned(),
            client: None,
            login_method: LoginMethod::AppleId,
            login_step: LoginStep::Credentials,
            anisette_servers,
            selected_anisette_url,
            anisette_loading: false,
            prompt_channel: None,
            inputs: None,
            _window_subscriptions: Vec::new(),
            login_task: None,
        }
    }
}

impl Account {
    fn invalidate_login(&mut self) -> u64 {
        if let Some(task) = self.login_task.take() {
            task.abort();
        }
        if let Some(channel) = self.prompt_channel.take() {
            channel.cancel_two_fa();
            channel.skip_store_credentials();
        }
        self.login_step = LoginStep::Credentials;
        self.generation = self.generation.wrapping_add(1);
        self.generation
    }

    fn is_current_session(&self, generation: u64, credential: &CredentialSession) -> bool {
        self.generation == generation
            && self
                .credential
                .as_ref()
                .is_some_and(|current| current.ptr_eq(credential))
    }

    pub(super) fn snapshot(&self) -> Option<std::sync::Arc<AppleAccountSummary>> {
        self.credential.as_ref()?.snapshot()
    }

    pub(super) fn id(&self) -> Option<u64> {
        self.snapshot().map(|summary| summary.account_id)
    }

    fn revoke(&mut self) {
        self.state = AccountState::SignedOut;
        if let Some(credential) = self.credential.take() {
            credential.revoke();
        }
    }

    pub(super) fn attach_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let inputs = LoginInputs::new(self.inputs.as_ref(), window, cx);
        let password_input = inputs.password.clone();
        let store_pw_input = inputs.store_password.clone();
        self._window_subscriptions = vec![
            cx.subscribe_in(&inputs.apple_id, window, move |this, _, event, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    if password_input.read(cx).value().is_empty() {
                        password_input.update(cx, |input, cx| input.focus(window, cx));
                    } else {
                        this.submit_apple_id_login(cx);
                    }
                }
            }),
            cx.subscribe_in(&inputs.password, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_apple_id_login(cx);
                }
            }),
            cx.subscribe_in(&inputs.two_fa_code, window, |this, _, event, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_two_fa(window, cx);
                }
            }),
            cx.subscribe_in(
                &inputs.store_apple_id,
                window,
                move |this, _, event, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. }) {
                        if store_pw_input.read(cx).value().is_empty() {
                            store_pw_input.update(cx, |input, cx| input.focus(window, cx));
                        } else {
                            this.submit_store_credentials(false, cx);
                        }
                    }
                },
            ),
            cx.subscribe_in(&inputs.store_password, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_store_credentials(false, cx);
                }
            }),
            cx.subscribe_in(&inputs.music_token, window, |this, _, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    this.submit_token_login(cx);
                }
            }),
        ];
        self.inputs = Some(inputs);
    }

    #[cfg(test)]
    pub(super) fn apple_id_value(&self, cx: &App) -> String {
        self.inputs
            .as_ref()
            .map(|inputs| inputs.apple_id.read(cx).value().to_string())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(super) fn password_value(&self, cx: &App) -> String {
        self.inputs
            .as_ref()
            .map(|inputs| inputs.password.read(cx).value().to_string())
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(super) fn message(&self) -> &str {
        &self.message
    }

    #[cfg(test)]
    pub(super) fn selected_anisette_url(&self) -> &str {
        &self.selected_anisette_url
    }

    #[cfg(test)]
    pub(super) fn anisette_servers(&self) -> &[AnisetteServer] {
        &self.anisette_servers
    }
}

pub(super) enum AccountEvent {
    SignedIn,
    Rejected {
        generation: u64,
        credential: CredentialSession,
    },
    Error(String),
}

impl EventEmitter<AccountEvent> for Account {}

impl Account {
    pub(super) fn new(client: Option<ProtocolClient>, _client_guid: String) -> Self {
        Self {
            client,
            ..Self::default()
        }
    }

    pub(super) fn restore_credential(&mut self, cx: &mut Context<Self>) {
        let task = RUNTIME.spawn(async move {
            tokio::task::spawn_blocking(CredentialStore::load)
                .await
                .context("读取 Apple Music 凭据任务异常退出")?
        });

        cx.spawn(async move |this, cx| {
            let Ok(result) = task.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| match result {
                Ok(Some(credential)) => {
                    this.state = AccountState::SignedIn;
                    this.message.clear();
                    this.install_credential_session(credential, cx);
                    cx.emit(AccountEvent::SignedIn);
                    cx.notify();
                }
                Ok(None) => {
                    this.state = AccountState::SignedOut;
                    this.message.clear();
                    #[cfg(not(test))]
                    this.refresh_anisette_servers(false, cx);
                    cx.notify();
                }
                Err(error) => {
                    this.state = AccountState::SignedOut;
                    this.message = format!("无法恢复登录：{error:#}");
                    #[cfg(not(test))]
                    this.refresh_anisette_servers(false, cx);
                    cx.emit(AccountEvent::Error(this.message.clone()));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn select_anisette_server(&mut self, address: String, cx: &mut Context<Self>) {
        let normalized = address.trim().trim_end_matches('/').to_owned();
        if normalized.is_empty() || self.selected_anisette_url == normalized {
            return;
        }
        self.selected_anisette_url = normalized;
        cx.notify();
    }

    fn refresh_anisette_servers(&mut self, report_error: bool, cx: &mut Context<Self>) {
        if self.anisette_loading {
            return;
        }
        self.anisette_loading = true;
        cx.notify();

        let task = RUNTIME.spawn(fetch_anisette_servers());
        cx.spawn(async move |this, cx| {
            let result = task
                .await
                .map_err(anyhow::Error::from)
                .and_then(|result| result);
            let _ = this.update(cx, |this, cx| {
                this.anisette_loading = false;
                match result {
                    Ok(servers) if !servers.is_empty() => {
                        let still_exists = servers.iter().any(|server| {
                            server
                                .normalized_address()
                                .eq_ignore_ascii_case(this.selected_anisette_url.trim_end_matches('/'))
                        });
                        if !still_exists {
                            this.selected_anisette_url = servers[0].address.clone();
                        }
                        this.anisette_servers = servers;
                    }
                    Err(error) if report_error => {
                        cx.emit(AccountEvent::Error(format!(
                            "刷新 Anisette 服务器列表失败：{error:#}"
                        )));
                    }
                    _ => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn select_login_method(&mut self, method: LoginMethod, cx: &mut Context<Self>) {
        if self.login_method == method || self.state == AccountState::Restoring {
            return;
        }
        self.invalidate_login();
        self.state = AccountState::SignedOut;
        self.login_method = method;
        self.message.clear();
        cx.notify();
    }

    fn submit_apple_id_login(&mut self, cx: &mut Context<Self>) {
        if self.state == AccountState::SigningIn {
            return;
        }
        let Some(inputs) = &self.inputs else {
            return;
        };
        let apple_id = inputs.apple_id.read(cx).value().to_string();
        let password = inputs.password.read(cx).value().to_string();
        if apple_id.trim().is_empty() || password.is_empty() {
            self.message = "请输入 Apple ID 和密码".to_owned();
            cx.notify();
            return;
        }

        let generation = self.invalidate_login();
        self.state = AccountState::SigningIn;
        self.login_step = LoginStep::Credentials;
        let anisette_url = self.selected_anisette_url.clone();
        self.message = format!("正在连接 Anisette（{anisette_url}）与 Apple GrandSlam…");
        cx.notify();

        let (sender, mut receiver) = mpsc::unbounded_channel();
        let task = RUNTIME.spawn(async move {
            run_apple_id_login(apple_id, password, Some(anisette_url), sender).await
        });
        self.login_task = Some(task.abort_handle());

        cx.spawn(async move |this, cx| {
            if let Ok(channel) = task.await {
                let _ = this.update(cx, |this, _| {
                    if this.generation == generation {
                        this.prompt_channel = Some(channel);
                    }
                });
            }
            while let Some(event) = receiver.recv().await {
                let completed = matches!(event, LoginEvent::Succeeded(_) | LoginEvent::Failed(_));
                let _ = this.update(cx, |this, cx| {
                    if this.generation == generation {
                        this.handle_login_event(event, cx);
                    }
                });
                if completed {
                    break;
                }
            }
        })
        .detach();
    }

    fn submit_two_fa(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(inputs) = &self.inputs else {
            return;
        };
        let code = inputs.two_fa_code.read(cx).value().trim().to_owned();
        if code.is_empty() {
            self.message = "请输入 6 位双重认证验证码".to_owned();
            cx.notify();
            return;
        }
        if let Some(channel) = &self.prompt_channel {
            inputs
                .two_fa_code
                .update(cx, |input, cx| input.set_value("", window, cx));
            self.login_step = LoginStep::Credentials;
            self.message = "正在验证双重认证代码并签发 Apple Music 令牌…".to_owned();
            channel.submit_two_fa(code);
            cx.notify();
        }
    }

    fn cancel_login(&mut self, cx: &mut Context<Self>) {
        self.invalidate_login();
        self.state = AccountState::SignedOut;
        self.message = "已取消登录".to_owned();
        cx.notify();
    }

    fn submit_store_credentials(&mut self, skip: bool, cx: &mut Context<Self>) {
        let Some(channel) = &self.prompt_channel else {
            return;
        };
        if skip {
            self.login_step = LoginStep::Credentials;
            self.message = "已跳过媒体与购买项目凭据，继续签发令牌…".to_owned();
            channel.skip_store_credentials();
            cx.notify();
            return;
        }
        let Some(inputs) = &self.inputs else {
            return;
        };
        let user = inputs.store_apple_id.read(cx).value().trim().to_owned();
        let pass = inputs.store_password.read(cx).value().to_string();
        if user.is_empty() || pass.is_empty() {
            self.message = "请填写媒体与购买项目账号和密码，或点击跳过".to_owned();
            cx.notify();
            return;
        }
        self.login_step = LoginStep::Credentials;
        self.message = "正在使用媒体与购买项目凭据登录 Apple Store…".to_owned();
        channel.submit_store_credentials(user, pass);
        cx.notify();
    }

    fn submit_token_login(&mut self, cx: &mut Context<Self>) {
        if self.state == AccountState::SigningIn {
            return;
        }
        let Some(inputs) = &self.inputs else {
            return;
        };
        let token = inputs.music_token.read(cx).value().trim().to_owned();
        if token.is_empty() {
            self.message = "请粘贴有效的 media-user-token".to_owned();
            cx.notify();
            return;
        }

        let generation = self.invalidate_login();
        self.state = AccountState::SigningIn;
        self.message = "正在验证 media-user-token…".to_owned();
        cx.notify();

        let (sender, mut receiver) = mpsc::unbounded_channel();
        let task = RUNTIME.spawn(async move {
            run_token_login(token, sender).await;
        });
        self.login_task = Some(task.abort_handle());

        cx.spawn(async move |this, cx| {
            while let Some(event) = receiver.recv().await {
                let completed = matches!(event, LoginEvent::Succeeded(_) | LoginEvent::Failed(_));
                let _ = this.update(cx, |this, cx| {
                    if this.generation == generation {
                        this.handle_login_event(event, cx);
                    }
                });
                if completed {
                    break;
                }
            }
        })
        .detach();
    }

    fn handle_login_event(&mut self, event: LoginEvent, cx: &mut Context<Self>) {
        match event {
            LoginEvent::Status(status) => {
                self.message = status;
            }
            LoginEvent::NeedsTwoFa { push_status } => {
                self.login_step = LoginStep::TwoFa { push_status };
                self.message = format!(
                    "已向受信任的 Apple 设备推送验证码（状态 {push_status}），请在下方输入 6 位代码"
                );
            }
            LoginEvent::NeedsStoreCredentials => {
                self.login_step = LoginStep::StoreCredentials;
                self.message =
                    "Apple Store 要求媒体与购买项目凭据（如与 Apple ID 不同可在此填写，否则可跳过）"
                        .to_owned();
            }
            LoginEvent::Succeeded(credential) => {
                self.login_task = None;
                self.prompt_channel = None;
                self.login_step = LoginStep::Credentials;
                self.state = AccountState::SignedIn;
                self.message.clear();
                self.install_credential_session(credential, cx);
                cx.emit(AccountEvent::SignedIn);
            }
            LoginEvent::Failed(error) => {
                self.login_task = None;
                self.prompt_channel = None;
                self.login_step = LoginStep::Credentials;
                self.state = AccountState::SignedOut;
                self.message = error.clone();
                cx.emit(AccountEvent::Error(error));
            }
        }
        cx.notify();
    }

    fn install_credential_session(
        &mut self,
        credential: CredentialSession,
        cx: &mut Context<Self>,
    ) {
        let generation = self.generation;
        let mut updates = credential.subscribe();
        self.credential = Some(credential.clone());

        cx.spawn(async move |this, cx| {
            while updates.changed().await.is_ok() {
                let keep_watching = this
                    .update(cx, |this, cx| {
                        if !this.is_current_session(generation, &credential) {
                            return false;
                        }
                        if credential.snapshot().is_none() {
                            cx.emit(AccountEvent::Rejected {
                                generation,
                                credential: credential.clone(),
                            });
                            return false;
                        }
                        true
                    })
                    .unwrap_or(false);
                if !keep_watching {
                    break;
                }
            }
        })
        .detach();
    }

    pub(super) fn validate_cached_credential(&mut self, cx: &mut Context<Self>) {
        let Some(credential) = self.credential.clone() else {
            return;
        };
        let Some(client) = self.client.clone() else {
            return;
        };
        let generation = self.generation;
        let task_credential = credential.clone();
        let task = RUNTIME.spawn(async move {
            tokio::time::timeout(
                Duration::from_secs(30),
                client.validate_credential(&task_credential),
            )
            .await
            .context("Apple Music 登录凭据验证等待超过 30 秒")
            .and_then(|result| result)
        });

        cx.spawn(async move |this, cx| {
            let Ok(Err(error)) = task.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| {
                if !this.is_current_session(generation, &credential)
                    || credential.snapshot().is_none()
                {
                    return;
                }
                cx.emit(AccountEvent::Error(format!(
                    "暂时无法验证 Apple Music 登录凭据：{error:#}"
                )));
                cx.notify();
            });
        })
        .detach();
    }
}

impl LyruneView {
    pub(super) fn handle_account_event(&mut self, event: &AccountEvent, cx: &mut Context<Self>) {
        match event {
            AccountEvent::SignedIn => {
                self.browser.update(cx, |browser, cx| {
                    browser.main_content = MainContent::Home;
                    browser.load_home(cx);
                    browser.load_library(false, cx);
                });
            }
            AccountEvent::Rejected {
                generation,
                credential,
            } => {
                if self
                    .account
                    .read(cx)
                    .is_current_session(*generation, credential)
                {
                    self.handle_credential_rejected(cx);
                }
            }
            AccountEvent::Error(message) => self.notify_error(message.clone(), cx),
        }
    }

    pub(super) fn logout(&mut self, cx: &mut Context<Self>) {
        if let (Some(client), Some(credential)) = (
            self.protocol_client.clone(),
            self.account.read(cx).credential.clone(),
        ) {
            drop(RUNTIME.spawn(async move {
                let _ = client.logout(&credential).await;
            }));
        }
        self.clear_account_session(cx);
    }

    fn handle_credential_rejected(&mut self, cx: &mut Context<Self>) {
        self.clear_account_session(cx);
        let message = "Apple Music 登录凭据已失效，请重新登录".to_owned();
        self.account.update(cx, |account, cx| {
            account.message = message.clone();
            cx.notify();
        });
        self.notify_error(message, cx);
    }

    fn clear_account_session(&mut self, cx: &mut Context<Self>) {
        self.account
            .update(cx, |account, _| account.invalidate_login());
        self.browser.update(cx, |browser, cx| {
            browser.library_generation = browser.library_generation.wrapping_add(1);
            browser.home.generation = browser.home.generation.wrapping_add(1);
            browser.charts.generation = browser.charts.generation.wrapping_add(1);
            browser.charts.loading = false;
            cx.notify();
        });
        self.playback
            .update(cx, |playback, _| playback.invalidate_session());
        self.account.update(cx, |account, cx| {
            account.revoke();
            account.profile = None;
            cx.notify();
        });
        self.browser.update(cx, |browser, cx| {
            browser.liked_tracks.clear();
            browser.liked_state_loading.clear();
            browser.liked_toggle_loading.clear();
            browser.pending_playlist_favorites.clear();
            browser.library_loading = false;
            browser.main_content = MainContent::Home;
            browser.navigation_history.clear();
            browser.home.playlists.clear();
            browser.home.scroll_handle.set_offset(Default::default());
            browser.home.loading = false;
            browser.home.loaded = false;
            browser.home.error = None;
            browser.home.recommendation_loading = None;
            browser.search.resource = None;
            browser.artist.selected = None;
            browser.artist.resource = None;
            browser.playlist.selected_index = None;
            browser.playlist.selected = None;
            browser.playlist.resource = None;
            browser.page_resource_cache = PageResourceCache::default();
            cx.notify();
        });
        self.quality_menu_open = false;
        self.account_menu_open = false;
        self.playback
            .update(cx, |playback, cx| playback.clear_session(cx));
        self.browser.update(cx, |browser, cx| {
            browser
                .sidebar_view
                .update(cx, |sidebar, cx| sidebar.reset_search(cx));
            browser.playlist_list.update(cx, |list, cx| {
                list.delegate_mut().clear();
                cx.notify();
            });
            browser.track_table.update(cx, |table, cx| {
                table.delegate_mut().clear();
                table.refresh(cx);
                cx.notify();
            });
            cx.notify();
        });
        self.account
            .update(cx, |account, _| account.message.clear());
        cx.notify();
    }

    pub(super) fn render_login(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let scale = text_scale(cx);
        let theme = cx.theme().clone();
        let account = self.account.read(cx);
        let busy = account.state == AccountState::SigningIn;
        let restoring = account.state == AccountState::Restoring;
        let method = account.login_method;
        let step = account.login_step;
        let message = account.message.clone();
        let anisette_servers = account.anisette_servers.clone();
        let selected_anisette_url = account.selected_anisette_url.clone();
        let anisette_loading = account.anisette_loading;
        let account_entity = self.account.clone();
        let selected_server = anisette_servers
            .iter()
            .find(|server| {
                server
                    .normalized_address()
                    .eq_ignore_ascii_case(selected_anisette_url.trim_end_matches('/'))
            })
            .cloned()
            .unwrap_or_else(|| AnisetteServer {
                name: selected_anisette_url
                    .trim_start_matches("https://")
                    .trim_start_matches("http://")
                    .to_owned(),
                address: selected_anisette_url.clone(),
            });

        let Some(inputs) = account.inputs.as_ref() else {
            return div().size_full().bg(theme.background).into_any_element();
        };
        let apple_id_input = inputs.apple_id.clone();
        let password_input = inputs.password.clone();
        let two_fa_input = inputs.two_fa_code.clone();
        let store_id_input = inputs.store_apple_id.clone();
        let store_pw_input = inputs.store_password.clone();
        let token_input = inputs.music_token.clone();

        let form: AnyElement = if restoring {
            v_flex()
                .size_full()
                .items_center()
                .justify_center()
                .gap_2()
                .child(
                    div()
                        .text_size(TEXT_SM * scale.body)
                        .text_color(theme.muted_foreground)
                        .child("正在恢复 Apple Music 会话…"),
                )
                .into_any_element()
        } else {
            match (method, step) {
                (LoginMethod::AppleId, LoginStep::Credentials) => v_flex()
                    .w_full()
                    .gap_3()
                    .child(
                        div()
                            .debug_selector(|| "login-apple-id-input".into())
                            .w_full()
                            .child(Input::new(&apple_id_input).disabled(busy)),
                    )
                    .child(
                        div()
                            .debug_selector(|| "login-password-input".into())
                            .w_full()
                            .child(Input::new(&password_input).disabled(busy)),
                    )
                    .child(
                        v_flex()
                            .w_full()
                            .gap_1()
                            .child(
                                h_flex()
                                    .w_full()
                                    .items_center()
                                    .justify_between()
                                    .child(
                                        div()
                                            .text_size(TEXT_XS * scale.small)
                                            .text_color(theme.muted_foreground)
                                            .child("Anisette 服务器"),
                                    )
                                    .child(
                                        Button::new("refresh-anisette-servers")
                                            .debug_selector(|| "login-refresh-anisette".into())
                                            .sized_label(
                                                if anisette_loading {
                                                    "刷新中…"
                                                } else {
                                                    "刷新列表"
                                                },
                                                TEXT_XS * scale.small,
                                            )
                                            .ghost()
                                            .xsmall()
                                            .disabled(busy || anisette_loading)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.account.update(cx, |account, cx| {
                                                    account.refresh_anisette_servers(true, cx)
                                                });
                                            })),
                                    ),
                            )
                            .child(
                                Button::new("anisette-server-picker")
                                    .debug_selector(|| "login-anisette-picker".into())
                                    .outline()
                                    .w_full()
                                    .h(px(36.))
                                    .dropdown_caret(true)
                                    .disabled(busy)
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .items_center()
                                            .justify_between()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .text_size(TEXT_SM * scale.body)
                                                    .text_ellipsis()
                                                    .child(selected_server.name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .text_size(TEXT_XS * scale.small)
                                                    .text_color(theme.muted_foreground)
                                                    .text_ellipsis()
                                                    .child(selected_server.host_label().to_owned()),
                                            ),
                                    )
                                    .dropdown_menu(move |menu, window, _| {
                                        anisette_servers.iter().fold(menu, |menu, server| {
                                            let addr = server.address.clone();
                                            let is_selected = server
                                                .normalized_address()
                                                .eq_ignore_ascii_case(
                                                    selected_anisette_url.trim_end_matches('/'),
                                                );
                                            let label = format!(
                                                "{}  ({})",
                                                server.name,
                                                server.host_label()
                                            );
                                            menu.item(
                                                PopupMenuItem::new(label)
                                                    .checked(is_selected)
                                                    .on_click(window.listener_for(
                                                        &account_entity,
                                                        move |account, _, _, cx| {
                                                            account.select_anisette_server(
                                                                addr.clone(),
                                                                cx,
                                                            );
                                                        },
                                                    )),
                                            )
                                        })
                                    }),
                            ),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap_2()
                            .child(
                                Button::new("apple-id-submit")
                                    .debug_selector(|| "login-apple-id-submit".into())
                                    .sized_label("使用 Apple ID 登录", TEXT_SM * scale.body)
                                    .primary()
                                    .flex_1()
                                    .h(px(40.))
                                    .loading(busy)
                                    .disabled(busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.account.update(cx, |account, cx| {
                                            account.submit_apple_id_login(cx)
                                        });
                                    })),
                            )
                            .when(busy, |this| {
                                this.child(
                                    Button::new("apple-id-cancel")
                                        .debug_selector(|| "login-cancel".into())
                                        .sized_label("取消", TEXT_SM * scale.body)
                                        .ghost()
                                        .h(px(40.))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.account.update(cx, |account, cx| {
                                                account.cancel_login(cx)
                                            });
                                        })),
                                )
                            }),
                    )
                    .child(
                        div()
                            .text_size(TEXT_XS * scale.small)
                            .text_color(theme.muted_foreground)
                            .child(
                                "纯 Rust GrandSlam SRP-6a 登录（支持 SideStore 最新 Anisette 服务器），支持 FairPlay 无损 / Hi-Res 与逐字歌词。",
                            ),
                    )
                    .into_any_element(),
                (LoginMethod::AppleId, LoginStep::TwoFa { .. }) => v_flex()
                    .w_full()
                    .gap_3()
                    .child(Input::new(&two_fa_input))
                    .child(
                        h_flex()
                            .w_full()
                            .gap_2()
                            .child(
                                Button::new("apple-2fa-submit")
                                    .sized_label("提交验证码", TEXT_SM * scale.body)
                                    .primary()
                                    .flex_1()
                                    .h(px(40.))
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.account.update(cx, |account, cx| {
                                            account.submit_two_fa(window, cx)
                                        });
                                    })),
                            )
                            .child(
                                Button::new("apple-2fa-cancel")
                                    .sized_label("取消", TEXT_SM * scale.body)
                                    .ghost()
                                    .h(px(40.))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.account
                                            .update(cx, |account, cx| account.cancel_login(cx));
                                    })),
                            ),
                    )
                    .into_any_element(),
                (LoginMethod::AppleId, LoginStep::StoreCredentials) => v_flex()
                    .w_full()
                    .gap_3()
                    .child(Input::new(&store_id_input))
                    .child(Input::new(&store_pw_input))
                    .child(
                        h_flex()
                            .w_full()
                            .gap_2()
                            .child(
                                Button::new("apple-store-submit")
                                    .sized_label("验证 Store 凭据", TEXT_SM * scale.body)
                                    .primary()
                                    .flex_1()
                                    .h(px(38.))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.account.update(cx, |account, cx| {
                                            account.submit_store_credentials(false, cx)
                                        });
                                    })),
                            )
                            .child(
                                Button::new("apple-store-skip")
                                    .sized_label("跳过", TEXT_SM * scale.body)
                                    .ghost()
                                    .h(px(38.))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.account.update(cx, |account, cx| {
                                            account.submit_store_credentials(true, cx)
                                        });
                                    })),
                            ),
                    )
                    .into_any_element(),
                (LoginMethod::MusicToken, _) => v_flex()
                    .w_full()
                    .gap_3()
                    .child(
                        div()
                            .debug_selector(|| "login-token-input".into())
                            .w_full()
                            .child(Input::new(&token_input).disabled(busy)),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .gap_2()
                            .child(
                                Button::new("token-submit")
                                    .debug_selector(|| "login-token-submit".into())
                                    .sized_label("使用 Token 登录", TEXT_SM * scale.body)
                                    .primary()
                                    .flex_1()
                                    .h(px(40.))
                                    .loading(busy)
                                    .disabled(busy)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.account.update(cx, |account, cx| {
                                            account.submit_token_login(cx)
                                        });
                                    })),
                            )
                            .when(busy, |this| {
                                this.child(
                                    Button::new("token-cancel")
                                        .debug_selector(|| "login-cancel".into())
                                        .sized_label("取消", TEXT_SM * scale.body)
                                        .ghost()
                                        .h(px(40.))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.account.update(cx, |account, cx| {
                                                account.cancel_login(cx)
                                            });
                                        })),
                                )
                            }),
                    )
                    .child(
                        div()
                            .text_size(TEXT_XS * scale.small)
                            .text_color(theme.muted_foreground)
                            .child(
                                "免密码登录：在浏览器登录 music.apple.com 后从 Cookie 中复制 media-user-token（支持 Widevine CENC AAC 播放）。",
                            ),
                    )
                    .into_any_element(),
            }
        };

        v_flex()
            .size_full()
            .image_cache(self.image_cache.clone())
            .font(self.preferences.read(cx).fonts.ui.clone())
            .text_size(TEXT_BASE * scale.body)
            .items_center()
            .justify_center()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(
                v_flex()
                    .w(px(420.))
                    .items_center()
                    .gap_5()
                    .p_7()
                    .rounded(theme.radius_lg)
                    .border_1()
                    .border_color(theme.border)
                    .bg(theme.group_box)
                    .shadow_lg()
                    .child(
                        v_flex()
                            .items_center()
                            .gap_2()
                            .child(lyrune_icon(self.preferences.read(cx).color_theme, px(44.)))
                            .child(
                                div()
                                    .mt_2()
                                    .text_size(rems(1.5) * scale.title)
                                    .font_bold()
                                    .child("登录 Lycoris"),
                            )
                            .child(
                                div()
                                    .text_size(TEXT_SM * scale.body)
                                    .text_color(theme.muted_foreground)
                                    .child("纯 Rust Apple Music 桌面客户端"),
                            ),
                    )
                    .child(
                        v_flex()
                            .w_full()
                            .min_h(px(210.))
                            .gap_3()
                            .child(form)
                            .when(!message.is_empty(), |this| {
                                this.child(
                                    div()
                                        .w_full()
                                        .text_size(TEXT_SM * scale.small)
                                        .text_color(theme.muted_foreground)
                                        .child(message),
                                )
                            }),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .justify_center()
                            .gap_2()
                            .pt_3()
                            .border_t_1()
                            .border_color(theme.border)
                            .child(
                                Button::new("switch-login-method")
                                    .debug_selector(|| "login-switch-method".into())
                                    .sized_label(
                                        match method {
                                            LoginMethod::AppleId => "改用 media-user-token 快捷登录",
                                            LoginMethod::MusicToken => "改用 Apple ID + 2FA 完整登录",
                                        },
                                        TEXT_SM * scale.body,
                                    )
                                    .ghost()
                                    .small()
                                    .disabled(restoring)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let next = match method {
                                            LoginMethod::AppleId => LoginMethod::MusicToken,
                                            LoginMethod::MusicToken => LoginMethod::AppleId,
                                        };
                                        this.account.update(cx, |account, cx| {
                                            account.select_login_method(next, cx)
                                        });
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }
}
