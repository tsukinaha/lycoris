use anyhow::Result;
use lycoris_api::CredentialSession;

pub struct CredentialStore;

impl CredentialStore {
    /// 加载已持久化的 Apple Music 会话（`$XDG_DATA_HOME/lycoris/auth-state.json`，
    /// 首次运行时自动只读导入已有的 `amdc/auth-state.json`）。
    pub fn load() -> Result<Option<CredentialSession>> {
        CredentialSession::load_saved()
    }
}
