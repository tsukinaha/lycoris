//! am-auth — Apple Music authentication in pure Rust.
//!
//! Pipeline (protocol decisions annotated at each site):
//! 1. GSA login via GrandSlam SRP-6a Apple variant ([`gsa`]) → dsid,
//!    GsIdmsToken, PET token — no wrapper, no `.so`, no container;
//! 2. developer token + music user token via the token endpoints
//!    ([`token`]) — the same wire protocol the closed Android wrapper
//!    spoke (wrapper/lite/tokens.cpp);
//! 3. state persistence in the data-home JSON store ([`gsettings`]) —
//!    the only credential store; the legacy state.json is a read-only
//!    one-time import.
//!
//! The public surface is [`Session`] / [`AuthError`]:
//! other crates (am-api, am-fp) consume exactly this contract.
//!
//! Credential red line: tokens/keys are never logged; credentials live
//! solely in the data-home store (0600) — never in a file we write
//! elsewhere. The raw password exists only in memory during the SRP
//! exchange (as the 32-byte s2k key).

pub(crate) mod adi;
mod adi_online;
mod bag;
mod private_file;
pub use adi_online::amd_action_headers;
pub mod gsa;
pub mod gsettings;
pub mod https;
pub mod sap;
pub mod sap_online;
mod signin;
pub mod store;
pub mod storefront;
pub mod token;

use base64::Engine;
use store::State;

/// One store-sign-in round plus the reference flow's password re-prompt.
///
/// Apple's store answers `failureType -5000` when it judges the
/// credentials wrong, and the Media & Purchases **account** can differ
/// from the Apple Account the GSA leg just accepted
/// (`AuthenticateFlow::_shouldRetryAfterIncorrectPassword`). `ask` is
/// consulted once; skipping (`None`) or repeating the same pair leaves
/// the original failure standing.
fn signin_retrying_store_password(
    initial: (&str, &str),
    mut attempt: impl FnMut(&str, &str) -> Result<signin::StoreSession, AuthError>,
    mut ask: impl FnMut() -> Result<Option<(String, String)>, AuthError>,
) -> Result<signin::StoreSession, AuthError> {
    let mut result = attempt(initial.0, initial.1);
    if let Err(AuthError::Protocol(msg)) = &result {
        // -5000 is the store's credentials verdict; a session that comes
        // back with `m-allowed: false` is the same verdict in the Music
        // dialect (the silent PET session authenticates but cannot mint),
        // so both must offer the Media & Purchases account.
        if msg.contains("failureType -5000") || msg.contains("m-allowed=false") {
            if let Some(alternate) = ask()? {
                if alternate.0 != initial.0 || alternate.1 != initial.1 {
                    result = attempt(&alternate.0, &alternate.1);
                }
            }
        }
    }
    result
}

/// Errors. Root causes are preserved via `#[source]` — never stringified.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// HTTP transport failure (ureq call). Boxed: ureq::Error is large and
    /// this keeps the error enum cheap to move.
    #[error("http: {0}")]
    Http(#[source] Box<ureq::Error>),

    /// HTTP response body read failure.
    #[error("http body read: {0}")]
    HttpRead(#[source] std::io::Error),

    /// SRP-6a safety check violated (B % N == 0, u == 0, or M2 mismatch).
    #[error("srp safety check failed")]
    SrpSafetyCheck,

    /// spd CBC decryption/unpadding failed.
    #[error("spd decrypt failed")]
    SpdDecrypt,

    /// `apptokens` envelope (`et`) failed its AES-GCM tag check or is
    /// malformed: the session key does not match or the answer was
    /// altered in transit.
    #[error("apptokens envelope decrypt failed")]
    AppTokenDecrypt,

    /// Apple protocol-level error (Status.ec / Status.em).
    #[error("apple error {0}: {1}")]
    Apple(i64, String),

    /// Plist encode/decode failure.
    #[error("plist: {0}")]
    Plist(#[source] plist::Error),

    /// Malformed/unexpected protocol payload (shape violation — no
    /// underlying error object exists).
    #[error("protocol: {0}")]
    Protocol(String),

    /// JSON payload parse failure (token/storefront endpoint responses).
    #[error("json parse ({context}): {source}")]
    Json {
        context: &'static str,
        #[source]
        source: serde_json::Error,
    },

    /// State store (GSettings backend) failure.
    #[error("state store: {0}")]
    Store(String),

    /// State file I/O failure, with context (legacy import / tests only).
    #[error("state io ({context}): {source}")]
    StateIo {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },

    /// Operation requires a logged-in session (missing dsid/pet).
    #[error("not logged in")]
    NotLoggedIn,

    /// 2FA was required but no usable code was provided.
    #[error("2fa required but not satisfied")]
    TwoFaRequired,
}

/// Account status snapshot.
#[derive(Debug, Clone)]
pub struct Status {
    pub logged_in: bool,
    pub storefront: String,
}

/// An authenticated Apple Music session.
///
/// Owns the persistent state (`store::State`) and refreshes tokens
/// lazily. HTTP uses plain `ureq` calls (same style as
/// rust/crates/media `http_get`; TLS verification always on).
pub struct Session {
    state: State,
}

impl Session {
    /// Load the session from the data home (the single credential
    /// store). A missing/empty state file first adopts a legacy
    /// `state.json` (read-only, one-time) when one exists, then yields
    /// a fresh anonymous session with a new persistent guid.
    pub fn load() -> Result<Self, AuthError> {
        if let Some(state) = gsettings::import_legacy(&gsettings::amdc_state_file()?)? {
            return Ok(Session { state });
        }
        if let Some(state) = gsettings::import_legacy(&crate::store::state_path()?)? {
            return Ok(Session { state });
        }
        Ok(Session {
            state: gsettings::load()?,
        })
    }

    /// Persist an explicit session state (used by direct media-user-token login).
    pub fn save_state(&self) -> Result<(), AuthError> {
        gsettings::save(&self.state)
    }

    /// Mutable access to session state for token-based login updates.
    pub fn state_mut(&mut self) -> &mut State {
        &mut self.state
    }

    /// Log in with an Apple ID through the pure-Rust GrandSlam SRP
    /// client ([`gsa`]) — the whole exchange runs in this process.
    ///
    /// The exchange yields the DS ID, the identity token and the PET;
    /// a second, password-authenticated exchange with the store
    /// ([`signin::store_signin`]) yields the store session
    /// (`X-Dsid` / `X-Token` / account cookies) the music-token mint is
    /// signed for; the storefront follows, and everything is persisted
    /// by [`gsettings::save`]. The password exists only in memory and is
    /// dropped on return.
    ///
    /// `two_fa` is consulted when either leg demands a second factor
    /// (trusted-device push); it receives the HTTP status the push came
    /// back with (401 is Apple's "pushed"). A rejected code surfaces as
    /// [`AuthError::TwoFaRequired`].
    ///
    /// The store judges the Media & Purchases credential, which can
    /// differ from the Apple Account password. On the store's credentials
    /// verdict (`failureType -5000`) the reference flow re-prompts for a
    /// password instead of failing
    /// (`AuthenticateFlow::_shouldRetryAfterIncorrectPassword`), so
    /// `store_password` is consulted once for a replacement. `Ok(None)`
    /// (or the same password) leaves the original failure standing.
    pub fn login_with_store_password(
        &mut self,
        user: &str,
        pass: &str,
        two_fa: impl FnMut(u16) -> Result<String, AuthError>,
        store_password: impl FnMut() -> Result<Option<(String, String)>, AuthError>,
    ) -> Result<(), AuthError> {
        let anisette = gsa::AnisetteSource::from_env();
        self.login_with_store_password_and_anisette(user, pass, &anisette, two_fa, store_password)
    }

    /// Same as [`Self::login_with_store_password`], using an explicitly chosen
    /// [`gsa::AnisetteSource`] instead of reading environment variables.
    pub fn login_with_store_password_and_anisette(
        &mut self,
        user: &str,
        pass: &str,
        anisette: &gsa::AnisetteSource,
        mut two_fa: impl FnMut(u16) -> Result<String, AuthError>,
        store_password: impl FnMut() -> Result<Option<(String, String)>, AuthError>,
    ) -> Result<(), AuthError> {
        if std::env::var_os("AM_NO_NETWORK").is_some() {
            return Err(AuthError::NotLoggedIn);
        }
        let device = gsa::DeviceIdentity::from_guid(&self.state.guid);
        let login = gsa::login(user, pass, &device, anisette, &mut two_fa)?;
        let spd = login.spd;
        // The machine this session was authenticated as. GrandSlam binds
        // the session to it, so a later exchange on the same session must
        // present the same identity (see `gsa::login`).
        self.state.anisette = Some(login.anisette);
        self.state.services = spd.services().map(str::to_string).collect();
        let pet = spd.pet.ok_or(AuthError::TwoFaRequired)?;
        self.state.dsid = Some(spd.dsid);
        let trimmed_user = user.trim();
        if !trimmed_user.is_empty() {
            self.state.account_email = Some(trimmed_user.to_string());
        }
        // The plist carries GsIdmsToken base64-encoded; the store keeps
        // the decoded bytes (and re-encodes on save).
        use base64::Engine as _;
        self.state.gs_idms_token = Some(
            base64::engine::general_purpose::STANDARD
                .decode(spd.gs_idms_token.as_bytes())
                .unwrap_or_else(|_| spd.gs_idms_token.into_bytes()),
        );
        self.state.pet = Some(pet);
        self.state.adsid = (!spd.adsid.is_empty()).then_some(spd.adsid);
        self.state.sk = (!spd.sk.is_empty()).then_some(spd.sk);
        self.state.c = (!spd.c.is_empty()).then_some(spd.c);
        // Persist the GSA credentials before minting anything: the
        // second factor is the expensive step (a push, a code), and a
        // failing `createMusicToken` must not throw it away — a retry
        // resumes from the stored PET.
        gsettings::save(&self.state)?;
        // Store leg: the account context the music-token mint is signed
        // for. Saved for the same reason — a failed mint must not cost
        // the password or another second-factor prompt.
        // The store session the music-token mint needs is the one the
        // password flow yields: the PET-only silent session authenticates
        // the account but answers `m-allowed: false` to `createMusicToken`
        // on the Music service. Try the real password sign-in first (the
        // same credentials the GrandSlam leg just used), and only fall
        // back to the PET when the store refuses it.
        let mut store = match signin_retrying_store_password(
            (user, pass),
            |store_user, secret| signin::store_signin(store_user, secret, &mut two_fa),
            store_password,
        ) {
            Ok(store) => Some(store),
            Err(e) => {
                eprintln!("amdc: store sign-in failed ({e})");
                None
            }
        };
        if store.is_none() {
            let pet_dsid = self.state.dsid.clone().unwrap_or_default();
            let pet_assertion = self.state.pet.clone().unwrap_or_default();
            store = match signin::store_signin_pet(user, &pet_assertion, &pet_dsid) {
                Ok(store) => Some(store),
                Err(e) => {
                    eprintln!("amdc: PET store sign-in unavailable ({e})");
                    None
                }
            };
        }
        self.state.store_session = store;
        gsettings::save(&self.state)?;
        self.refresh_tokens()?;
        Ok(())
    }

    /// [`Session::login_with_store_password`] without the store-password
    /// re-prompt: both legs receive the same password.
    pub fn login(
        &mut self,
        user: &str,
        pass: &str,
        two_fa: impl FnMut(u16) -> Result<String, AuthError>,
    ) -> Result<(), AuthError> {
        self.login_with_store_password(user, pass, two_fa, || Ok(None))
    }

    /// Build a session around an explicit state (test surface / injection).
    pub fn from_state(state: State) -> Self {
        Session { state }
    }

    /// Refresh dev/music tokens + storefront from the current pet.
    ///
    /// Public: a login whose second factor succeeded but whose token
    /// mint failed leaves a stored PET, and this re-mints from it with
    /// no password and no new push.
    pub fn refresh_tokens(&mut self) -> Result<(), AuthError> {
        if std::env::var_os("AM_NO_NETWORK").is_some() {
            return Err(AuthError::NotLoggedIn);
        }
        // Dev token: after the store sign-in the apiToken endpoint yields
        // the native app's token, whose scopes the web token lacks (lyrics
        // refuses the web token). Without a store session it answers 401,
        // so the credential-free web scrape remains the pre-login source.
        let dev = match self.state.store_session.as_ref() {
            Some(store) => match token::fetch_dev_token(self.state.dsid.as_deref(), Some(store)) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("amdc: native dev token unavailable ({e}); using the web token");
                    token::scrape_web_dev_token()?
                }
            },
            None => match token::scrape_web_dev_token() {
                Ok(t) => t,
                Err(e) => {
                    token::fetch_dev_token(self.state.dsid.as_deref(), None).map_err(|_| e)?
                }
            },
        };

        // Music token: mint a fresh one when we hold a PET (post-login);
        // otherwise keep the migrated/cached one only until its JWT exp.
        // An expired token without a PET must not be reused. The reference
        // sends the developer token as the assertion and carries the
        // account context in its closed `URLRequest` (`reqCtx`); without
        // that context, retry with the fresh PET, which is the account's
        // own assertion. Both failures are surfaced.
        let music = match (&self.state.pet, &self.state.music_token) {
            (Some(pet), _) => match token::fetch_music_token(
                &self.state.guid,
                &dev,
                self.state.dsid.as_deref(),
                self.state.store_session.as_ref(),
            ) {
                Ok(t) => t,
                Err(dev_err) => match token::fetch_music_token(
                    &self.state.guid,
                    pet,
                    self.state.dsid.as_deref(),
                    self.state.store_session.as_ref(),
                ) {
                    Ok(t) => t,
                    Err(pet_err) => {
                        return Err(AuthError::Protocol(format!(
                            "createMusicToken failed with dev token ({dev_err}) and PET ({pet_err})"
                        )))
                    }
                },
            },
            (None, Some(cached)) if music_token_is_fresh(cached) => cached.clone(),
            (None, _) => return Err(AuthError::NotLoggedIn),
        };

        let storefront = match token::fetch_storefront(&dev, &music) {
            Ok(sf) => sf,
            // Fallback: the dev token is a JWT whose payload often carries
            // a storefront claim. Best-effort only (unverified payload —
            // the token itself came from Apple over TLS).
            Err(e) => jwt_storefront_claim(&dev).ok_or(e)?,
        };
        self.state.dev_token = Some(dev);
        self.state.music_token = Some(music);
        self.state.storefront = Some(storefront);
        gsettings::save(&self.state)?;
        Ok(())
    }

    /// Whether the session has GSA credentials and tokens.
    pub fn status(&self) -> Result<Status, AuthError> {
        // "Logged in" = able to lease and decrypt: the media tokens are the
        // playback credential (GSA pet/dsid are the optional login-chain
        // artifacts for re-minting the music token).
        let logged_in = self.state.dev_token.as_deref().is_some_and(token_is_fresh)
            && self
                .state
                .music_token
                .as_deref()
                .is_some_and(music_token_is_fresh);
        Ok(Status {
            logged_in,
            storefront: self.state.storefront.clone().unwrap_or_default(),
        })
    }

    /// Whether this login carries the store sign-in's account context
    /// (`X-Dsid`/`X-Token`/cookies). Logins minted before that leg
    /// existed have none, and the music-token mint refuses without it.
    pub fn has_store_session(&self) -> bool {
        self.state.store_session.is_some()
    }

    /// Log out: drop every credential (media tokens, GSA pet/dsid,
    /// storefront) but keep the device guid, and persist the cleared
    /// state to GSettings. The next `status` reports logged out; a new
    /// `login` re-mints everything.
    pub fn logout(&mut self) -> Result<(), AuthError> {
        self.state.dev_token = None;
        self.state.music_token = None;
        self.state.pet = None;
        self.state.dsid = None;
        self.state.adsid = None;
        self.state.sk = None;
        self.state.c = None;
        self.state.services.clear();
        self.state.anisette = None;
        self.state.gs_idms_token = None;
        self.state.storefront = None;
        self.state.store_session = None;

        gsettings::save(&self.state)
    }

    /// Developer token (cached; refreshed lazily when absent or past JWT exp).
    pub fn dev_token(&mut self) -> Result<String, AuthError> {
        self.dev_token_with(Self::refresh_tokens)
    }

    fn dev_token_with(
        &mut self,
        refresh: impl FnOnce(&mut Self) -> Result<(), AuthError>,
    ) -> Result<String, AuthError> {
        if let Some(token) = &self.state.dev_token {
            if token_is_fresh(token) {
                return Ok(token.clone());
            }
        }
        refresh(self)?;
        match self.state.dev_token.clone() {
            Some(token) if token_is_fresh(&token) => Ok(token),
            Some(_) => Err(AuthError::Protocol(
                "refreshed developer token has no valid JWT exp".into(),
            )),
            None => Err(AuthError::NotLoggedIn),
        }
    }

    /// Music user token (JWTs refresh at exp; opaque tokens refresh after a 401).
    pub fn music_token(&mut self) -> Result<String, AuthError> {
        self.music_token_with(Self::refresh_tokens)
    }

    fn music_token_with(
        &mut self,
        refresh: impl FnOnce(&mut Self) -> Result<(), AuthError>,
    ) -> Result<String, AuthError> {
        if let Some(token) = &self.state.music_token {
            if music_token_is_fresh(token) {
                return Ok(token.clone());
            }
        }
        refresh(self)?;
        match self.state.music_token.clone() {
            Some(token) if music_token_is_fresh(&token) => Ok(token),
            Some(_) => Err(AuthError::Protocol("refreshed music token is empty".into())),
            None => Err(AuthError::NotLoggedIn),
        }
    }

    /// Storefront id ("us"/"jp") from the cached state.
    pub fn storefront(&self) -> Result<String, AuthError> {
        self.state
            .storefront
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or(AuthError::NotLoggedIn)
    }

    /// The persistent device guid (createMusicToken body field).
    pub fn guid(&self) -> &str {
        &self.state.guid
    }

    /// The stored state (contains tokens — callers must not log them).
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Raw 60-byte Store/ADI profile data used by device playback SBSync.
    ///
    /// The value stays in memory and is returned only for authenticated
    /// Store protocol requests; callers must not log or persist it.
    pub fn device_profile_data(&self) -> Result<[u8; 60], AuthError> {
        if self.state.store_session.is_none() {
            return Err(AuthError::Protocol(
                "device playback requires a Store session".into(),
            ));
        }
        adi_online::store_profile_data().map_err(AuthError::Protocol)
    }
}

impl Default for Session {
    fn default() -> Self {
        Session {
            state: State {
                guid: store::generate_guid(),
                ..State::default()
            },
        }
    }
}

fn jwt_payload(jwt: &str) -> Option<serde_json::Value> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn jwt_exp(jwt: &str) -> Option<u64> {
    jwt_payload(jwt)?.get("exp")?.as_u64()
}

fn token_is_fresh(token: &str) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    jwt_exp(token).is_some_and(|exp| now < exp)
}

/// Music user tokens are JWTs on some account flows and opaque on others.
/// JWTs expire locally; opaque tokens are re-minted after an API 401.
fn music_token_is_fresh(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if jwt_payload(token).is_some() {
        token_is_fresh(token)
    } else {
        true
    }
}

/// Best-effort storefront extraction from a dev-token JWT payload.
fn jwt_storefront_claim(jwt: &str) -> Option<String> {
    jwt_payload(jwt)?
        .get("storefront")?
        .as_str()
        .map(str::to_string)
}

impl From<ureq::Error> for AuthError {
    fn from(e: ureq::Error) -> Self {
        AuthError::Http(Box::new(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_default_gates_accessors() {
        let mut s = Session::default();
        let status = s.status().unwrap();
        assert!(!status.logged_in);
        assert!(status.storefront.is_empty());
        // Not logged in: storefront and tokens must fail cleanly.
        assert!(matches!(s.storefront(), Err(AuthError::NotLoggedIn)));
        std::env::set_var("AM_NO_NETWORK", "1");
        assert!(matches!(s.dev_token(), Err(AuthError::NotLoggedIn)));
        assert!(matches!(s.music_token(), Err(AuthError::NotLoggedIn)));
        std::env::remove_var("AM_NO_NETWORK");
        assert_eq!(s.guid().len(), 16);
        assert!(s.guid().chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn session_state_accessors() {
        let s = Session::from_state(State {
            dsid: Some("1".into()),
            pet: Some("p".into()),
            dev_token: Some(jwt_with_exp(u64::MAX)),
            music_token: Some(jwt_with_exp(u64::MAX)),
            storefront: Some("jp".into()),
            guid: "0123456789ABCDEF".into(),
            gs_idms_token: None,
            ..State::default()
        });
        assert_eq!(s.storefront().unwrap(), "jp");
        assert!(s.status().unwrap().logged_in);
        assert_eq!(s.guid(), "0123456789ABCDEF");
    }

    fn jwt_with_exp(exp: u64) -> String {
        let payload = format!(r#"{{"exp":{exp},"storefront":"us"}}"#);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
        format!("header.{b64}.sig")
    }

    #[test]
    fn jwt_storefront_claim_extracts_payload() {
        let jwt = jwt_with_exp(9_999_999_999);
        assert_eq!(jwt_storefront_claim(&jwt).as_deref(), Some("us"));
        assert_eq!(jwt_exp(&jwt), Some(9_999_999_999));
        assert!(jwt_storefront_claim("not-a-jwt").is_none());
        assert!(token_is_fresh(&jwt_with_exp(u64::MAX)));
        assert!(!token_is_fresh(&jwt_with_exp(0)));
        assert!(!token_is_fresh("opaque-token"));
    }

    #[test]
    fn expired_cached_tokens_are_refreshed() {
        let fresh_dev = jwt_with_exp(u64::MAX);
        let fresh_music = jwt_with_exp(u64::MAX);
        let mut s = Session::from_state(State {
            dev_token: Some(jwt_with_exp(0)),
            music_token: Some(jwt_with_exp(0)),
            ..State::default()
        });
        let mut dev_refreshes = 0;
        let dev = s
            .dev_token_with(|session| {
                dev_refreshes += 1;
                session.state.dev_token = Some(fresh_dev.clone());
                Ok(())
            })
            .unwrap();
        assert_eq!(dev, fresh_dev);
        assert_eq!(dev_refreshes, 1);

        let mut music_refreshes = 0;
        let music = s
            .music_token_with(|session| {
                music_refreshes += 1;
                session.state.music_token = Some(fresh_music.clone());
                Ok(())
            })
            .unwrap();
        assert_eq!(music, fresh_music);
        assert_eq!(music_refreshes, 1);

        s.dev_token_with(|_| panic!("fresh developer token must not refresh"))
            .unwrap();
        s.music_token_with(|_| panic!("fresh music token must not refresh"))
            .unwrap();
    }

    #[test]
    fn opaque_music_tokens_remain_usable_until_an_api_401() {
        let mut session = Session::from_state(State {
            music_token: Some("opaque-music-token".into()),
            ..State::default()
        });
        session
            .music_token_with(|_| panic!("opaque token must not refresh eagerly"))
            .unwrap();

        session.state.music_token = Some(jwt_with_exp(0));
        let mut refreshes = 0;
        let refreshed = session.music_token_with(|session| {
            refreshes += 1;
            session.state.music_token = Some("fresh-opaque-token".into());
            Ok(())
        });
        assert_eq!(refreshed.unwrap(), "fresh-opaque-token");
        assert_eq!(refreshes, 1);
    }

    #[test]
    fn store_credential_refusal_retries_with_the_media_password() {
        let mut seen = Vec::new();
        let mut asked = 0;
        let out = signin_retrying_store_password(
            ("apple-account", "account-pass"),
            |account, secret| {
                seen.push((account.to_string(), secret.to_string()));
                if secret == "media" {
                    Ok(signin::StoreSession::default())
                } else {
                    Err(AuthError::Protocol(
                        "store sign-in refused: failureType -5000".into(),
                    ))
                }
            },
            || {
                asked += 1;
                Ok(Some(("media-account".into(), "media".into())))
            },
        );
        assert!(out.is_ok());
        assert_eq!(
            seen,
            [
                ("apple-account".to_string(), "account-pass".to_string()),
                ("media-account".to_string(), "media".to_string())
            ]
        );
        assert_eq!(asked, 1);
    }

    #[test]
    fn store_credential_refusal_without_a_new_password_does_not_retry() {
        for answer in [
            Some(("apple-account".to_string(), "account-pass".to_string())),
            None,
        ] {
            let mut attempts = 0;
            let out = signin_retrying_store_password(
                ("apple-account", "account-pass"),
                |_, _| {
                    attempts += 1;
                    Err(AuthError::Protocol(
                        "store sign-in refused: failureType -5000".into(),
                    ))
                },
                || Ok(answer.clone()),
            );
            assert!(matches!(out, Err(AuthError::Protocol(_))));
            assert_eq!(attempts, 1, "answer {answer:?}");
        }
    }

    #[test]
    fn store_non_credential_refusal_does_not_prompt() {
        let mut asked = false;
        let out = signin_retrying_store_password(
            ("apple-account", "account-pass"),
            |_, _| {
                Err(AuthError::Protocol(
                    "store sign-in refused: failureType 1008".into(),
                ))
            },
            || {
                asked = true;
                Ok(Some(("media-account".into(), "media".into())))
            },
        );
        assert!(matches!(out, Err(AuthError::Protocol(_))));
        assert!(!asked);
    }
}
