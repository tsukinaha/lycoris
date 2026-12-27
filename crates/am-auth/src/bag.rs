//! The Android store URL bag shared by sign-in, SAP setup, token exchange
//! and store provisioning.
//!
//! The bag is UA-scoped: `init.itunes.apple.com/bag.xml` answers a Mac /
//! generic bag to an `akd` or absent User-Agent (whose `authenticateAccount`
//! is the retired `/native/fast` endpoint and whose `sign-sap-setup` is the
//! legacy endpoint), and the Android Music bag to the Music/Android UA
//! (`/auth/v1/native`, the current `signSapSetup`, and the
//! ` t:music31` storefront suffix).

use std::sync::Mutex;

use serde_json::Value;

/// Android Music client User-Agent used for the store bag and store/AMD
/// edges. Matches `DEFAULT_AGENT` in the reference clients.
pub(crate) const STORE_AGENT: &str =
    "Music/6.0 Android/14 model/Pixel 8 build/1447 (dt:66)";
pub(crate) const STORE_LANGUAGE: &str = "en-US";

const BAG_URL: &str = "https://init.itunes.apple.com/bag.xml?ix=6&format=json&locale=en-US";
const DEFAULT_STOREFRONT_ID: &str = "143441";

#[derive(Debug, Clone)]
pub(crate) struct StoreBag {
    pub authenticate_account: String,
    pub sap_cert: Option<String>,
    pub sap_setup: Option<String>,
    pub amd_finish_provisioning: Option<String>,
    /// `X-Apple-Store-Front` header value (`storeFrontId` + suffix).
    pub storefront: String,
}

static CACHE: Mutex<Option<StoreBag>> = Mutex::new(None);

/// Fetch and cache the Android store bag for this process.
pub(crate) fn store_bag() -> Result<StoreBag, String> {
    if let Ok(guard) = CACHE.lock() {
        if let Some(bag) = guard.as_ref() {
            return Ok(bag.clone());
        }
    }
    let bag = fetch()?;
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some(bag.clone());
    }
    Ok(bag)
}

fn fetch() -> Result<StoreBag, String> {
    let resp = crate::https::apple_agent()
        .get(BAG_URL)
        .set("User-Agent", STORE_AGENT)
        .set("Accept", "*/*")
        .call()
        .map_err(|e| format!("store URL bag: {e}"))?;
    let mut raw = Vec::new();
    {
        use std::io::Read as _;
        resp.into_reader()
            .read_to_end(&mut raw)
            .map_err(|e| format!("store URL bag read: {e}"))?;
    }
    let value: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("store URL bag JSON: {e}"))?;
    let root = value
        .as_object()
        .ok_or("store URL bag is not an object")?;
    let bag = root
        .get("urlBag")
        .and_then(Value::as_object)
        .unwrap_or(root);
    let authenticate_account = text(bag.get("authenticateAccount"))
        .filter(|u| u.starts_with("https://"))
        .ok_or("store URL bag has no authenticateAccount")?;
    let id = text(bag.get("storeFrontId")).unwrap_or_else(|| DEFAULT_STOREFRONT_ID.to_string());
    let suffix = text(bag.get("storefront-header-suffix")).unwrap_or_default();
    Ok(StoreBag {
        authenticate_account,
        sap_cert: text(bag.get("sign-sap-setup-cert")),
        sap_setup: text(bag.get("sign-sap-setup")),
        amd_finish_provisioning: text(bag.get("amd-finish-provisioning")),
        storefront: format!("{id}{suffix}"),
    })
}

fn text(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
