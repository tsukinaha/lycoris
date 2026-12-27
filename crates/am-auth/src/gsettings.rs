//! Plain-file session state under `$XDG_DATA_HOME/lycoris/`.
//!
//! The single credential location is `auth-state.json` in the data
//! home (0600, created on first write). An existing `amdc/auth-state.json`
//! or legacy `am/state.json` is imported read-only on first run.

use crate::{AuthError, State};
use std::path::{Path, PathBuf};

fn data_dir_for(app: &str) -> Result<PathBuf, AuthError> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        let xdg = xdg.trim();
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join(app));
        }
    }
    #[cfg(windows)]
    {
        if let Some(dir) = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))
            .filter(|v| !v.is_empty())
        {
            return Ok(PathBuf::from(dir).join(app));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(profile)
                .join(".local")
                .join("share")
                .join(app));
        }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    Ok(PathBuf::from(home).join(".local/share").join(app))
}

pub fn data_dir() -> Result<PathBuf, AuthError> {
    data_dir_for("lycoris")
}

/// Optional `amdc` session file for one-time read-only migration.
pub fn amdc_state_file() -> Result<PathBuf, AuthError> {
    Ok(data_dir_for("amdc")?.join("auth-state.json"))
}

fn state_file() -> Result<PathBuf, AuthError> {
    Ok(data_dir()?.join("auth-state.json"))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
    crate::private_file::write_atomic(path, bytes)
        .map_err(|e| AuthError::Store(format!("write {}: {e}", path.display())))
}

/// Load the session state. Only a missing file creates a fresh state;
/// malformed, empty and unreadable existing files remain hard errors.
pub fn load() -> Result<State, AuthError> {
    load_from(&state_file()?)
}

fn load_from(path: &Path) -> Result<State, AuthError> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(State {
                guid: crate::store::generate_guid(),
                ..State::default()
            })
        }
        Err(e) => return Err(AuthError::Store(format!("auth-state read: {e}"))),
    };
    serde_json::from_str(&raw).map_err(|e| AuthError::Store(format!("auth-state parse: {e}")))
}

/// Persist the session state (the single credential location).
pub fn save(state: &State) -> Result<(), AuthError> {
    let raw = serde_json::to_string(state)
        .map_err(|e| AuthError::Store(format!("auth-state serialize: {e}")))?;
    write_private(&state_file()?, raw.as_bytes())
}

/// One-time import: adopt a legacy `state.json` (read-only) if present
/// and no state exists yet. The file is NOT deleted (user's own file,
/// user's own call to remove it) but is never written again.
pub fn import_legacy(path: &std::path::Path) -> Result<Option<State>, AuthError> {
    match std::fs::metadata(state_file()?) {
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(AuthError::Store(format!("auth-state metadata: {e}"))),
    }
    match std::fs::read(path) {
        Ok(bytes) => {
            let state: State = serde_json::from_slice(&bytes)
                .map_err(|e| AuthError::Store(format!("legacy state parse: {e}")))?;
            save(&state)?;
            Ok(Some(state))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(AuthError::Store(format!("legacy state read: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_missing_file_creates_a_fresh_state() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        assert_eq!(load_from(&missing).unwrap().guid.len(), 16);

        let empty = dir.path().join("empty.json");
        std::fs::write(&empty, b"").unwrap();
        assert!(matches!(load_from(&empty), Err(AuthError::Store(_))));

        let unreadable_shape = dir.path().join("directory.json");
        std::fs::create_dir(&unreadable_shape).unwrap();
        assert!(matches!(
            load_from(&unreadable_shape),
            Err(AuthError::Store(_))
        ));
    }

    #[test]
    fn private_writes_replace_complete_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth-state.json");
        write_private(&path, br#"{"guid":"first"}"#).unwrap();
        write_private(&path, br#"{"guid":"second","pet":"token"}"#).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            br#"{"guid":"second","pet":"token"}"#
        );
    }
}
