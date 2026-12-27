use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};
use std::sync::{Arc, mpsc as std_mpsc};

use am_auth::{AuthError, Session as AuthSession};
use anyhow::{Context as _, Result, ensure};
use arc_swap::ArcSwapOption;
use parking_lot::Mutex as PlMutex;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

/// 账号会话的轻量只读摘要（供 UI 显示与缓存隔离，不含敏感凭据）。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct AppleAccountSummary {
    /// 账号数字 ID（优先取 Apple DSID，Token 登录时由 token 稳定派生）。
    pub account_id: u64,
    /// Apple Music 商店区（如 `"us"`、`"cn"`、`"jp"`）。
    pub storefront: String,
    /// 是否持有完整的 Apple Store 会话（无损 FairPlay 与设备分发需要）。
    pub has_store_session: bool,
    /// 可选展示名（Apple ID 邮箱或 DSID）。
    pub display_name: String,
}

impl AppleAccountSummary {
    pub fn from_session(session: &AuthSession, label: Option<&str>) -> Option<Self> {
        let status = session.status().ok()?;
        if !status.logged_in {
            return None;
        }
        let state = session.state();
        let dsid = state
            .store_session
            .as_ref()
            .and_then(|s| s.dsid.as_deref())
            .or(state.dsid.as_deref());
        let account_id = dsid
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|&id| id != 0)
            .unwrap_or_else(|| {
                let mut hasher = DefaultHasher::new();
                state
                    .music_token
                    .as_deref()
                    .unwrap_or(&state.guid)
                    .hash(&mut hasher);
                hasher.finish().max(1)
            });
        let display_name = label
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| dsid.map(|id| format!("Apple ID ({id})")))
            .unwrap_or_else(|| format!("Apple Music ({})", status.storefront.to_uppercase()));
        Some(Self {
            account_id,
            storefront: status.storefront,
            has_store_session: session.has_store_session(),
            display_name,
        })
    }
}

/// 线程安全的 Apple Music 登录会话句柄，封装纯 Rust `am_auth::Session`。
#[derive(Clone)]
pub struct CredentialSession {
    inner: Arc<CredentialSessionInner>,
}

struct CredentialSessionInner {
    auth: Arc<PlMutex<AuthSession>>,
    summary: ArcSwapOption<AppleAccountSummary>,
    updates: watch::Sender<u64>,
}

impl CredentialSession {
    pub fn from_auth_session(auth: AuthSession, label: Option<&str>) -> Result<Self> {
        let summary = AppleAccountSummary::from_session(&auth, label)
            .context("Apple Music 会话未登录或令牌已过期")?;
        let (updates, _) = watch::channel(0);
        Ok(Self {
            inner: Arc::new(CredentialSessionInner {
                auth: Arc::new(PlMutex::new(auth)),
                summary: ArcSwapOption::from(Some(Arc::new(summary))),
                updates,
            }),
        })
    }

    /// 从磁盘加载已保存的 `am-auth` 会话（含从 `amdc` 的一次性只读导入）。
    pub fn load_saved() -> Result<Option<Self>> {
        let mut session = AuthSession::load().context("读取 Apple Music 登录状态失败")?;
        let status = session.status().context("检查 Apple Music 登录状态失败")?;
        if status.logged_in {
            return Ok(Some(Self::from_auth_session(session, None)?));
        }
        // 若持有 PET 但令牌已过期，尝试静默刷新一次。
        if session.state().pet.is_some() && session.refresh_tokens().is_ok() {
            return Ok(Some(Self::from_auth_session(session, None)?));
        }
        Ok(None)
    }

    /// 供单元测试或离线场景构造合成会话。
    pub fn from_state(state: am_auth::store::State, label: Option<&str>) -> Result<Self> {
        Self::from_auth_session(AuthSession::from_state(state), label)
    }

    /// 构造离线测试用合成会话（无需依赖 `am-auth` 类型）。
    pub fn from_summary(summary: AppleAccountSummary) -> Self {
        let (updates, _) = watch::channel(0);
        Self {
            inner: Arc::new(CredentialSessionInner {
                auth: Arc::new(PlMutex::new(AuthSession::default())),
                summary: ArcSwapOption::from(Some(Arc::new(summary))),
                updates,
            }),
        }
    }

    pub fn snapshot(&self) -> Option<Arc<AppleAccountSummary>> {
        self.inner.summary.load_full()
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.updates.subscribe()
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub fn revoke(&self) -> Option<Arc<AppleAccountSummary>> {
        let previous = self.inner.summary.swap(None);
        if previous.is_some() {
            self.notify_update();
        }
        previous
    }

    pub fn auth_handle(&self) -> Arc<PlMutex<AuthSession>> {
        self.inner.auth.clone()
    }

    pub fn refresh_summary(&self) {
        let current_label = self
            .snapshot()
            .map(|summary| summary.display_name.clone());
        let next = {
            let guard = self.inner.auth.lock();
            AppleAccountSummary::from_session(&guard, current_label.as_deref()).map(Arc::new)
        };
        self.inner.summary.store(next);
        self.notify_update();
    }

    pub fn logout_persisted(&self) -> Result<()> {
        self.revoke();
        self.inner
            .auth
            .lock()
            .logout()
            .context("清除 Apple Music 本地凭据失败")
    }

    fn notify_update(&self) {
        self.inner
            .updates
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }
}

pub fn new_client_guid() -> String {
    Uuid::new_v4().simple().to_string().to_ascii_uppercase()
}

/// GPUI 登录界面与后台 GrandSlam SRP / 2FA 线程之间的交互回复通道。
#[derive(Clone)]
pub struct LoginPromptChannel {
    two_fa_tx: std_mpsc::Sender<Option<String>>,
    store_cred_tx: std_mpsc::Sender<Option<(String, String)>>,
}

impl LoginPromptChannel {
    pub fn submit_two_fa(&self, code: String) {
        let _ = self.two_fa_tx.send(Some(code));
    }

    pub fn cancel_two_fa(&self) {
        let _ = self.two_fa_tx.send(None);
    }

    pub fn submit_store_credentials(&self, apple_id: String, password: String) {
        let _ = self.store_cred_tx.send(Some((apple_id, password)));
    }

    pub fn skip_store_credentials(&self) {
        let _ = self.store_cred_tx.send(None);
    }
}

pub enum LoginEvent {
    Status(String),
    NeedsTwoFa {
        push_status: u16,
    },
    NeedsStoreCredentials,
    Succeeded(CredentialSession),
    Failed(String),
}

/// 在阻塞线程执行纯 Rust GrandSlam SRP + 2FA + Store 登录流程，通过通道与 GPUI 交互。
pub async fn run_apple_id_login(
    apple_id: String,
    password: String,
    events: mpsc::UnboundedSender<LoginEvent>,
) -> LoginPromptChannel {
    let (two_fa_tx, two_fa_rx) = std_mpsc::channel::<Option<String>>();
    let (store_cred_tx, store_cred_rx) = std_mpsc::channel::<Option<(String, String)>>();
    let channel = LoginPromptChannel {
        two_fa_tx,
        store_cred_tx,
    };

    tokio::task::spawn_blocking(move || {
        let trimmed_id = apple_id.trim().to_owned();
        if trimmed_id.is_empty() || password.is_empty() {
            let _ = events.send(LoginEvent::Failed("请输入 Apple ID 和密码".to_owned()));
            return;
        }
        let _ = events.send(LoginEvent::Status(
            "正在配置原生 ADI 设备身份并连接 Apple GrandSlam…".to_owned(),
        ));
        let mut session = match AuthSession::load() {
            Ok(session) => session,
            Err(error) => {
                let _ = events.send(LoginEvent::Failed(format!("初始化登录状态失败：{error}")));
                return;
            }
        };

        let result = session.login_with_store_password(
            &trimmed_id,
            &password,
            |push_status| {
                let _ = events.send(LoginEvent::NeedsTwoFa { push_status });
                match two_fa_rx.recv() {
                    Ok(Some(code)) if !code.trim().is_empty() => Ok(code.trim().to_owned()),
                    _ => Err(AuthError::TwoFaRequired),
                }
            },
            || {
                let _ = events.send(LoginEvent::NeedsStoreCredentials);
                match store_cred_rx.recv() {
                    Ok(Some((user, pass))) if !user.trim().is_empty() && !pass.is_empty() => {
                        Ok(Some((user.trim().to_owned(), pass)))
                    }
                    _ => Ok(None),
                }
            },
        );

        match result {
            Ok(()) => match CredentialSession::from_auth_session(session, Some(&trimmed_id)) {
                Ok(credential) => {
                    let _ = events.send(LoginEvent::Succeeded(credential));
                }
                Err(error) => {
                    let _ = events.send(LoginEvent::Failed(format!("{error:#}")));
                }
            },
            Err(error) => {
                let raw = error.to_string();
                let hint = if raw.contains("-22406")
                    || raw.contains("-29004")
                    || raw.contains("-80009")
                    || raw.contains("503")
                    || raw.contains("anisette")
                {
                    "（Apple 设备验证服务暂时拒绝或不可用，可稍后重试、配置 AM_ANISETTE_URL，或点击下方「改用 media-user-token 快捷登录」）"
                } else {
                    ""
                };
                let _ = events.send(LoginEvent::Failed(format!("Apple ID 登录失败：{raw}{hint}")));
            }
        }
    });

    channel
}

/// 直接使用网页端复制的 `media-user-token` 登录（无需密码与 2FA，适合快捷登录与 CENC 播放）。
pub async fn run_token_login(
    music_user_token: String,
    events: mpsc::UnboundedSender<LoginEvent>,
) {
    let status_events = events.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<CredentialSession> {
        let token = music_user_token.trim().to_owned();
        ensure!(!token.is_empty(), "请输入 media-user-token");
        let _ = status_events.send(LoginEvent::Status(
            "正在获取 Apple Music 开发者令牌并验证账户区域…".to_owned(),
        ));
        let dev_token =
            am_auth::token::scrape_web_dev_token().context("获取 Apple Music 开发者令牌失败")?;
        let storefront = am_auth::token::fetch_storefront(&dev_token, &token)
            .context("验证 media-user-token 失败，请检查令牌是否有效且未过期")?;

        let mut session = AuthSession::load().context("读取本地会话文件失败")?;
        let state = session.state_mut();
        state.dev_token = Some(dev_token);
        state.music_token = Some(token);
        state.storefront = Some(storefront);
        session
            .save_state()
            .context("保存 Apple Music 令牌到本地失败")?;

        CredentialSession::from_auth_session(session, None)
    })
    .await;

    match result {
        Ok(Ok(credential)) => {
            let _ = events.send(LoginEvent::Succeeded(credential));
        }
        Ok(Err(error)) => {
            let _ = events.send(LoginEvent::Failed(format!("{error:#}")));
        }
        Err(error) => {
            let _ = events.send(LoginEvent::Failed(format!("登录任务异常退出：{error}")));
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::*;

    fn synthetic_jwt() -> String {
        let payload = format!(r#"{{"exp":{},"storefront":"jp"}}"#, u64::MAX);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        format!("header.{b64}.sig")
    }

    #[test]
    fn credential_session_tracks_summary_and_revocation() {
        let state = am_auth::store::State {
            dsid: Some("10086".into()),
            dev_token: Some(synthetic_jwt()),
            music_token: Some("opaque-token".into()),
            storefront: Some("jp".into()),
            guid: "0123456789ABCDEF".into(),
            ..Default::default()
        };
        let session = CredentialSession::from_state(state, Some("user@icloud.com")).unwrap();
        let snap = session.snapshot().unwrap();
        assert_eq!(snap.account_id, 10086);
        assert_eq!(snap.storefront, "jp");
        assert_eq!(snap.display_name, "user@icloud.com");

        let revoked = session.revoke().unwrap();
        assert!(Arc::ptr_eq(&snap, &revoked));
        assert!(session.snapshot().is_none());
    }
}
