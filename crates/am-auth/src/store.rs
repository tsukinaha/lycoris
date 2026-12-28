//! Persistent session state: state.json under $XDG_DATA_HOME/am.
//!
//! Schema (serde camelCase):
//! `{ "dsid", "adsid", "gsIdmsToken", "pet", "sk", "c", "services",
//!    "anisette", "devToken", "musicToken", "storefront", "guid" }`
//!
//! The file is written with 0600 permissions and an atomic
//! write-then-rename (mirrors wrapper/lite/tokens.cpp
//! `write_token_file`). The `guid` is a random 16-hex-uppercase
//! persistent device identifier (mirrors the Android DeviceGUID the
//! wrapper feeds to createMusicToken).

use std::fs;
use std::path::PathBuf;

use rand::RngCore;

use crate::AuthError;

/// The machine a login was authenticated as: the stable identity fields
/// of the anisette pair the login used. GrandSlam binds a session to the
/// machine that earned it, so every later exchange on that session
/// (`apptokens`) must present the same one; the one-time passwords
/// (`md` / `md_m`) are fetched fresh per request and never stored.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnisetteIdentity {
    /// `X-Mme-Device-Id`.
    pub device_id: Option<String>,
    /// `X-Apple-I-MD-LU`.
    pub local_user: Option<String>,
    /// `X-MMe-Client-Info`.
    pub client_info: Option<String>,
    /// `X-Apple-I-MD-RINFO`.
    pub rinfo: String,
}

/// Stored session state (state.json). All fields optional except `guid` —
/// a partially-populated file is still loadable so tokens can be filled in
/// lazily.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    /// Apple DS ID (`spd` adsid).
    pub dsid: Option<String>,
    /// GsIdmsToken bytes, base64 in JSON.
    #[serde(default, with = "serde_base64_opt")]
    pub gs_idms_token: Option<Vec<u8>>,
    /// PET token (`t.com.apple.gs.idms.pet.token`).
    pub pet: Option<String>,
    /// Account DS ID GUID (`spd` adsid) — the `u` of the `apptokens`
    /// exchange. Distinct from the numeric `dsid`.
    #[serde(default)]
    pub adsid: Option<String>,
    /// 32-byte application-token key (`spd` sk) and its challenge
    /// (`spd` c), base64 in JSON: the `apptokens` exchange is keyed on
    /// `sk`, which a PET alone does not provide.
    #[serde(default, with = "serde_base64_opt")]
    pub sk: Option<Vec<u8>>,
    #[serde(default, with = "serde_base64_opt")]
    pub c: Option<Vec<u8>>,
    /// The service ids the login `spd` issued tokens for (names only —
    /// the tokens themselves are never stored here). The post-2FA `spd`
    /// carries ~21; which ones decides whether a Music token has to be
    /// exchanged separately.
    #[serde(default)]
    pub services: Vec<String>,
    /// The anisette machine identity the login was authenticated as
    /// (absent on a state written before this field existed).
    #[serde(default)]
    pub anisette: Option<AnisetteIdentity>,
    /// Cached developer token (apiToken response "token").
    pub dev_token: Option<String>,
    /// Cached music user token (createMusicToken response "music_token").
    pub music_token: Option<String>,
    /// Two-letter storefront ("us"/"jp").
    pub storefront: Option<String>,
    /// 16-char uppercase hex persistent device GUID.
    pub guid: String,
    /// Optional non-secret Apple ID email saved for display on session restore.
    #[serde(default)]
    pub account_email: Option<String>,
    /// The store session a login minted (`auth/v1/native/fast`): the
    /// account context `createMusicToken` is signed for. Absent on a
    /// state written before the store leg existed.
    #[serde(default)]
    pub store_session: Option<crate::signin::StoreSession>,
}

mod serde_base64_opt {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => base64::engine::general_purpose::STANDARD
                .encode(bytes)
                .serialize(s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt: Option<String> = Option::deserialize(d)?;
        match opt {
            None => Ok(None),
            Some(s) => base64::engine::general_purpose::STANDARD
                .decode(s.as_bytes())
                .map(Some)
                .map_err(serde::de::Error::custom),
        }
    }
}

/// Resolve the state file path: $XDG_DATA_HOME/am/state.json, falling back
/// to ~/.local/share/am/state.json (dirs::data_dir).
pub fn state_path() -> Result<PathBuf, AuthError> {
    let dir = dirs::data_dir().ok_or_else(|| AuthError::StateIo {
        context: "no XDG data dir",
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "data dir unavailable"),
    })?;
    Ok(dir.join("am").join("state.json"))
}

/// Load state from the default path; a missing file yields a fresh state
/// with a newly generated guid.
pub fn load() -> Result<State, AuthError> {
    load_from(&state_path()?)
}

/// Load state from an explicit path (test surface). Missing file → fresh
/// state with a new guid; the caller decides when to persist.
pub fn load_from(path: &std::path::Path) -> Result<State, AuthError> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<State>(&bytes).map_err(|e| AuthError::Json {
            context: "state.json parse",
            source: e,
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State {
            guid: generate_guid(),
            ..State::default()
        }),
        Err(e) => Err(AuthError::StateIo {
            context: "state.json read",
            source: e,
        }),
    }
}

/// Persist state to the default path (atomic tmp+rename, 0600).
pub fn save(state: &State) -> Result<(), AuthError> {
    let path = state_path()?;
    save_to(state, &path)
}

/// Persist state to an explicit path (atomic tmp+rename, 0600).
pub fn save_to(state: &State, path: &std::path::Path) -> Result<(), AuthError> {
    let bytes = serde_json::to_vec(state).map_err(|e| AuthError::Json {
        context: "state.json serialize",
        source: e,
    })?;
    crate::private_file::write_atomic(path, &bytes).map_err(|e| AuthError::StateIo {
        context: "state.json atomic write",
        source: e,
    })
}

/// Generate a fresh 16-char uppercase hex GUID (persistent device id for
/// createMusicToken — same role as the Android DeviceGUID in
/// wrapper/lite/tokens.cpp `get_guid`).
pub fn generate_guid() -> String {
    let mut b = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode_upper(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn guid_shape() {
        let g = generate_guid();
        assert_eq!(g.len(), 16);
        assert!(g
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
    }

    #[test]
    fn save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let state = State {
            dsid: Some("1000000001".into()),
            gs_idms_token: Some(vec![1, 2, 3, 255]),
            pet: Some("synthetic-pet".into()),
            adsid: Some("abcdef01".into()),
            sk: Some((0u8..32).collect()),
            c: Some(b"challenge".to_vec()),
            services: vec!["com.apple.gs.idms.hb".into(), "com.apple.gs.idms.pet".into()],
            anisette: Some(AnisetteIdentity {
                device_id: Some("8ABE1294-3529-4841-A4B7-1C2D3E4F5A6B".into()),
                local_user: Some("MTU2Rjk0RTFGNDQ3RTc4ODRFODZGMTYzQUJDRA==".into()),
                client_info: Some("<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".into()),
                rinfo: "67437824".into(),
            }),
            dev_token: Some("synthetic-dev".into()),
            music_token: Some("synthetic-music".into()),
            storefront: Some("jp".into()),
            guid: "ABCDEF0123456789".into(),
            account_email: Some("user@example.com".into()),
            store_session: None,
        };
        save_to(&state, &path).unwrap();

        // 0600 permissions (POSIX only — Windows has no mode bits).
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_from(&path).unwrap();
        assert_eq!(loaded.dsid.as_deref(), Some("1000000001"));
        assert_eq!(loaded.gs_idms_token.as_deref(), Some(&[1u8, 2, 3, 255][..]));
        assert_eq!(loaded.pet.as_deref(), Some("synthetic-pet"));
        assert_eq!(loaded.adsid.as_deref(), Some("abcdef01"));
        assert_eq!(
            loaded.sk.as_deref(),
            Some(&(0u8..32).collect::<Vec<u8>>()[..])
        );
        assert_eq!(loaded.c.as_deref(), Some(&b"challenge"[..]));
        assert_eq!(
            loaded.services,
            ["com.apple.gs.idms.hb", "com.apple.gs.idms.pet"]
        );
        assert_eq!(loaded.anisette, state.anisette);
        assert_eq!(
            loaded
                .anisette
                .as_ref()
                .and_then(|a| a.device_id.as_deref()),
            Some("8ABE1294-3529-4841-A4B7-1C2D3E4F5A6B")
        );
        assert_eq!(loaded.dev_token.as_deref(), Some("synthetic-dev"));
        assert_eq!(loaded.music_token.as_deref(), Some("synthetic-music"));
        assert_eq!(loaded.storefront.as_deref(), Some("jp"));
        assert_eq!(loaded.guid, "ABCDEF0123456789");

        // JSON uses camelCase keys per the schema.
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("\"gsIdmsToken\""));
        assert!(raw.contains("\"adsid\""));
        assert!(raw.contains("\"sk\""));
        assert!(raw.contains("\"c\""));
        assert!(raw.contains("\"services\""));
        assert!(raw.contains("\"anisette\""));
        assert!(raw.contains("\"clientInfo\""));
        // Old files (no `anisette`) still load.
        let old: State = serde_json::from_slice(br#"{"guid":"0123456789ABCDEF"}"#).unwrap();
        assert!(old.anisette.is_none());
        assert!(raw.contains("\"devToken\""));
        assert!(raw.contains("\"musicToken\""));
        assert!(raw.contains("\"storefront\""));
        assert!(raw.contains("\"guid\""));
    }

    #[test]
    fn missing_file_yields_fresh_guid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let st = load_from(&path).unwrap();
        assert_eq!(st.guid.len(), 16);
        assert!(st.dsid.is_none());
        assert!(st.pet.is_none());
    }

    #[test]
    fn load_accepts_partial_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        fs::write(&path, br#"{"guid":"0123456789ABCDEF","pet":"x"}"#).unwrap();
        let st = load_from(&path).unwrap();
        assert_eq!(st.guid, "0123456789ABCDEF");
        assert_eq!(st.pet.as_deref(), Some("x"));
        assert!(st.dev_token.is_none());
    }

    #[test]
    fn empty_and_unreadable_existing_state_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        fs::write(&path, b"").unwrap();
        assert!(load_from(&path).is_err());
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            load_from(&path),
            Err(AuthError::StateIo {
                context: "state.json read",
                ..
            })
        ));
    }

    #[test]
    fn concurrent_saves_produce_one_complete_state() {
        use std::sync::{Arc, Barrier};

        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().join("state.json"));
        let writers = 12;
        let start = Arc::new(Barrier::new(writers + 1));
        let mut handles = Vec::new();
        for writer in 0..writers {
            let path = path.clone();
            let start = start.clone();
            handles.push(std::thread::spawn(move || {
                let state = State {
                    guid: format!("{writer:016X}"),
                    pet: Some("p".repeat((writer + 1) * 17)),
                    ..State::default()
                };
                start.wait();
                save_to(&state, &path)
            }));
        }
        start.wait();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
        let state = load_from(&path).unwrap();
        let writer = usize::from_str_radix(&state.guid, 16).unwrap();
        assert_eq!(state.pet.unwrap().len(), (writer + 1) * 17);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
