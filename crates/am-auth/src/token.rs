//! Apple Music token endpoints — developer token (apiToken) and music user
//! token (createMusicToken), plus the storefront lookup.
//!
//! Wire format reference: the wrapper's closed-library call surface,
//! wrapper/lite/tokens.cpp (`get_dev_token_impl`,
//! `get_music_user_token_impl`). The Rust implementation speaks the same
//! protocol with plain `ureq` requests:
//!
//! - dev token: GET https://sf-api-token-service.itunes.apple.com/apiToken
//!   ?clientId=musicAndroid&version=1 → JSON `{"token": "..."}`
//! - music user token: POST
//!   https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/createMusicToken
//!   with a JSON body {guid, assertion, tcc-acceptance-date: <millis>}
//!   and the Android Music client headers → JSON `{"music_token": "..."}`
//!   (the wrapper passes its developer token as `assertion`; both that
//!   and the PET are refused with `AMD-Action:createMusicToken:SP` when
//!   sent over a plain request — see `fetch_music_token`)
//! - storefront: GET https://amp-api.music.apple.com/v1/me/storefront with
//!   Bearer dev token + media-user-token music token → JSON data[0].id

use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::AuthError;

const API_TOKEN_URL: &str = "https://sf-api-token-service.itunes.apple.com/apiToken";
const CREATE_MUSIC_TOKEN_URL: &str =
    "https://play.itunes.apple.com/WebObjects/MZPlay.woa/wa/createMusicToken";
const STOREFRONT_URL: &str = "https://amp-api.music.apple.com/v1/me/storefront";

/// Android Music client identity headers, copied verbatim from the
/// reference Android Music client (the apiToken GET carries only the
/// query parameters).
const BUNDLE_ID: &str = "com.apple.android.music";
const BUNDLE_VERSION: &str = crate::bag::STORE_AGENT;

#[derive(Deserialize)]
struct DevTokenResponse {
    token: String,
}

#[derive(Deserialize)]
struct MusicTokenResponse {
    music_token: String,
}

#[derive(Deserialize)]
struct StorefrontResponse {
    data: Vec<StorefrontItem>,
}

#[derive(Deserialize)]
struct StorefrontItem {
    id: String,
}

/// Fetch a developer token via the public web scrape (zhaarey
/// `amp-api/token.go`): load music.apple.com, follow the `index~*.js`
/// bundle, extract the embedded `eyJ…` JWT. This path needs no
/// credentials and no device identity — it is the pure-Rust dev-token
/// source. The apiToken endpoint (`fetch_dev_token`) is kept for the
/// Android-client identity path.
pub fn scrape_web_dev_token() -> Result<String, AuthError> {
    let body = http_get("https://music.apple.com")?;
    let page = String::from_utf8(body)
        .map_err(|e| AuthError::Protocol(format!("music.apple.com body: {e}")))?;
    let js_path = page
        .split("/assets/")
        .skip(1)
        .filter_map(|s| s.split(['"', '\'']).next())
        .map(|name| format!("/assets/{name}"))
        .find(|p| p.ends_with(".js"))
        .ok_or_else(|| AuthError::Protocol("no index~ bundle link".into()))?;
    let js = http_get(&format!("https://music.apple.com{js_path}"))?;
    let text = String::from_utf8(js)
        .map_err(|e| AuthError::Protocol(format!("bundle body: {e}")))?;
    // JWT segments: header/payload/signature, base64url characters only.
    let tok = find_jwt(&text)
        .ok_or_else(|| AuthError::Protocol("no JWT in bundle".into()))?;
    Ok(tok)
}

/// Locate a JWT (`eyJ…`) in the bundle text: scan for the sentinel
/// prefix, then take the longest run of base64url + dot characters.
fn find_jwt(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut idx = 0;
    while let Some(rel) = s[idx..].find("eyJ") {
        let start = idx + rel;
        let mut end = start;
        while end < b.len() {
            let c = b[end];
            if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.' {
                end += 1;
            } else {
                break;
            }
        }
        let cand = &s[start..end];
        if cand.split('.').count() == 3 && cand.len() > 80 {
            return Some(cand.to_string());
        }
        idx = start + 3;
    }
    None
}

/// Fetch a developer token. Mirrors tokens.cpp `get_dev_token_impl`:
/// GET apiToken with clientId=musicAndroid&version=1, plus the anisette
/// device identity the closed `URLRequest` adds. The endpoint also checks
/// the account session: without the store context it answers 401
/// `verificationFailure` (probed 2026-12-03); with it the token carries
/// the native app's scopes, which the anonymous web token lacks (`lyrics`
/// entities are refused for the web token: "'lyrics' entities require
/// permissions"). Prefer [`scrape_web_dev_token`] when no login exists.
pub fn fetch_dev_token(
    dsid: Option<&str>,
    store: Option<&crate::signin::StoreSession>,
) -> Result<String, AuthError> {
    // The apiToken signature is not the (empty) body. The authenticated
    // URL bag's `signed-actions.apiToken.apiToken` config lists the
    // values to concatenate, in order, plus the `clientId` query field
    // (read 2026-12-03 from the bag fetched with a store session):
    //   x-apple-store-front x-apple-client-application
    //   x-request-timestamp x-apple-amd-m x-dsid  +  clientId
    // with no separators. Signing the body instead answers 401
    // `verificationFailure`.
    const CLIENT_APPLICATION: &str = "com.apple.android.music";
    const CLIENT_ID: &str = "musicAndroid";
    let mut req = crate::https::apple_agent()
        .get(API_TOKEN_URL)
        .query("clientId", CLIENT_ID)
        .query("version", "1")
        .set("User-Agent", BUNDLE_VERSION)
        .set("Accept-Language", crate::bag::STORE_LANGUAGE)
        .set("Accept", "*/*");
    // The store account header is `X-Dsid` (capital D, lowercase sid;
    // see the closed storeservicescore's AuthenticateFlow auth headers),
    // not `X-Apple-DSID`. The store session's own DS ID wins over the
    // GSA one, as in the mint.
    let mut x_dsid = dsid.map(str::to_string);
    let mut store_front = None::<String>;
    if let Some(store) = store {
        if let Some(d) = store.dsid.as_deref() {
            x_dsid = Some(d.to_string());
        }
        store_front = store.store_front.clone();
        if let Some(token) = &store.x_token {
            req = req.set("X-Token", token);
        }
        if !store.cookies.is_empty() {
            req = req.set("Cookie", &store.cookies.join("; "));
        }
    }
    if let Some(d) = &x_dsid {
        req = req.set("X-Dsid", d);
    }
    if let Some(f) = &store_front {
        req = req.set("X-Apple-Store-Front", f);
    }
    let amd = crate::adi_online::amd_action_headers()
        .map_err(|e| AuthError::Protocol(format!("apiToken: {e}")))?;
    let amd_m = amd
        .iter()
        .find(|(name, _)| *name == "X-Apple-AMD-M")
        .map(|(_, value)| value.as_str())
        .unwrap_or("");
    let timestamp = crate::adi_online::unix_now()
        .map_err(|e| AuthError::Protocol(format!("apiToken: {e}")))?;
    let timestamp = timestamp.to_string();
    let signed = format!(
        "{}{}{}{}{}{}",
        store_front.as_deref().unwrap_or(""),
        CLIENT_APPLICATION,
        timestamp,
        amd_m,
        x_dsid.as_deref().unwrap_or(""),
        CLIENT_ID
    );
    let signature = crate::sap_online::sign(signed.as_bytes())
        .map_err(|e| AuthError::Protocol(format!("apiToken SAP: {e}")))?;
    req = req
        .set("X-Request-Timestamp", &timestamp)
        .set("X-Apple-Client-Application", CLIENT_APPLICATION)
        .set("X-Apple-ActionSignature", &signature);
    for (name, value) in amd {
        req = req.set(name, &value);
    }
    let resp = req.call().map_err(|e| match e {
        ureq::Error::Status(code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            let body: String = body.chars().take(300).collect();
            AuthError::Protocol(format!("apiToken: status {code}: {body}"))
        }
        other => AuthError::from(other),
    })?;
    let body = read_body(resp)?;
    let parsed: DevTokenResponse = serde_json::from_slice(&body)
        .map_err(|e| AuthError::Json { source: e, context: "dev token" })?;
    Ok(parsed.token)
}

fn http_get(url: &str) -> Result<Vec<u8>, AuthError> {
    let resp = crate::https::apple_agent()
        .get(url)
        .set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36")
        .call()
        .map_err(AuthError::from)?;
    read_body(resp)
}


/// Fetch a music user token. Mirrors tokens.cpp
/// `get_music_user_token_impl`: POST createMusicToken with the persistent
/// GUID and an `assertion`. The wrapper routes the request through the
/// closed `storeservicescore` `URLRequest`, which adds the Android ADI
/// pair (`X-Apple-AMD` / `X-Apple-AMD-M`); here that pair comes from the
/// native Store profile. Over a plain request without it, both the
/// developer token and the PET are refused (`AMD-Action:
/// createMusicToken:SP`).
///
/// The `User-Agent` is not cosmetic: without the `Music/<v> … (dt:66)`
/// string the edge answers an empty 500 before the body is read, whatever
/// the assertion is (observed 2026-12-02; an empty assertion gets the
/// same 500, so nothing about the request was evaluated).
///
/// `store` is the account context the reference's closed `URLRequest`
/// carries: the login's store session (`X-Dsid`, `X-Token`, the account
/// cookies). The mint is signed for that account; without it the edge
/// answers "SSL token invalid or expired".
pub fn fetch_music_token(
    guid: &str,
    pet_assertion: &str,
    dsid: Option<&str>,
    store: Option<&crate::signin::StoreSession>,
) -> Result<String, AuthError> {
    let tcc = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
        .to_string();
    let guid = store
        .and_then(|s| s.guid.as_deref())
        .filter(|g| !g.is_empty())
        .unwrap_or(guid);
    let body = serde_json::json!({
        "guid": guid,
        "assertion": pet_assertion,
        "tcc-acceptance-date": tcc,
    })
    .to_string();
    // BaseHeaders + the Android Music createMusicToken headers. This edge
    // is explicitly unsigned (`NoSign` in the reference clients): signing
    // the body makes the request an invalid action.
    let mut request = crate::https::apple_agent()
        .post(CREATE_MUSIC_TOKEN_URL)
        .set("Content-Type", "application/json; charset=UTF-8")
        .set("Accept", "application/json")
        .set("User-Agent", BUNDLE_VERSION)
        .set("Accept-Language", crate::bag::STORE_LANGUAGE)
        .set("X-Apple-Requesting-Bundle-Id", BUNDLE_ID)
        .set("X-Apple-Requesting-Bundle-Version", BUNDLE_VERSION);
    // The AMD pair only; it must carry the current time counter.
    match crate::adi_online::amd_action_headers() {
        Ok(headers) => {
            for (name, value) in headers {
                if name == "X-Apple-AMD" || name == "X-Apple-AMD-M" {
                    request = request.set(name, &value);
                }
            }
        }
        Err(e) => eprintln!("amdc: native ADI AMD unavailable: {e}"),
    }
    if let Some(store) = store {
        if let Some(dsid) = store.dsid.as_deref().or(dsid) {
            request = request.set("X-Dsid", dsid);
        }
        if let Some(token) = &store.x_token {
            request = request.set("X-Token", token);
        }
        if let Some(front) = &store.store_front {
            request = request.set("X-Apple-Store-Front", front);
        }
        // Replayed only when the process-local jar has nothing (a
        // `refresh`): ureq overwrites the header from the jar otherwise.
        if !store.cookies.is_empty() {
            request = request.set("Cookie", &store.cookies.join("; "));
        }
    } else if let Some(dsid) = dsid {
        request = request.set("X-Dsid", dsid);
    }
    let resp = match request.send_string(&body) {
        Ok(r) => r,
        // ureq hides a 4xx/5xx body behind the status. Surface it.
        Err(ureq::Error::Status(code, r)) => {
            let raw = read_body(r).unwrap_or_default();
            return Err(AuthError::Protocol(format!(
                "createMusicToken: status {code}: {}",
                String::from_utf8_lossy(&raw).trim()
            )));
        }
        Err(e) => return Err(AuthError::Http(Box::new(e))),
    };
    let raw = read_body(resp)?;
    parse_music_token(&raw)
}

/// The createMusicToken body: `{"music_token": "…"}` on success. A
/// refused mint is an HTTP 200 carrying a **plist** with `m-allowed`
/// false and a `customerMessage` (`AMD-Action:createMusicToken:SP`) —
/// parsed as JSON it is only a syntax error, so name the refusal.
fn parse_music_token(raw: &[u8]) -> Result<String, AuthError> {
    match serde_json::from_slice::<MusicTokenResponse>(raw) {
        Ok(parsed) => Ok(parsed.music_token),
        Err(e) => {
            let refused = plist::from_bytes::<plist::Value>(raw)
                .ok()
                .and_then(|v| v.as_dictionary().map(|d| d.to_owned()))
                .filter(|d| d.get("m-allowed").and_then(|v| v.as_boolean()) == Some(false));
            match refused {
                Some(d) => {
                    let msg = d
                        .get("customerMessage")
                        .and_then(|v| v.as_string())
                        .unwrap_or("");
                    let ftype = d
                        .get("failureType")
                        .and_then(|v| v.as_string())
                        .unwrap_or("");
                    Err(AuthError::Protocol(format!(
                        "createMusicToken refused (m-allowed=false): {msg} {ftype}"
                    )))
                }
                None => Err(AuthError::Json {
                    context: "createMusicToken response parse",
                    source: e,
                }),
            }
        }
    }
}

/// Look up the account storefront (two-letter code like "us"/"jp") via
/// amp-api. Mirrors the media crate's header set: Bearer dev token +
/// media-user-token. The amp-api storefront id arrives as e.g. "jp"
/// (data[0].id); if it comes back numeric, pass it through — the caller
/// caches the raw value.
pub fn fetch_storefront(dev_token: &str, music_token: &str) -> Result<String, AuthError> {
    let resp = crate::https::apple_agent().get(STOREFRONT_URL)
        .set("Authorization", &format!("Bearer {dev_token}"))
        .set("media-user-token", music_token)
        .set("Origin", "https://music.apple.com")
        .call()
        .map_err(AuthError::from)?;
    let raw = read_body(resp)?;
    let parsed: StorefrontResponse = serde_json::from_slice(&raw).map_err(|e| AuthError::Json {
        context: "storefront response parse",
        source: e,
    })?;
    parsed
        .data
        .into_iter()
        .next()
        .map(|item| item.id)
        .ok_or_else(|| AuthError::Protocol("storefront response has no data".into()))
}

fn read_body(resp: ureq::Response) -> Result<Vec<u8>, AuthError> {
    let mut buf = Vec::new();
    resp.into_reader()
        .read_to_end(&mut buf)
        .map_err(AuthError::HttpRead)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_token_response_parse() {
        let body = br#"{"token":"synthetic-dev-token-abc","other":1}"#;
        let parsed: DevTokenResponse = serde_json::from_slice(body).unwrap();
        assert_eq!(parsed.token, "synthetic-dev-token-abc");
    }

    #[test]
    fn music_token_response_parse() {
        let body = br#"{"music_token":"synthetic-music-token-xyz","status":0}"#;
        let parsed: MusicTokenResponse = serde_json::from_slice(body).unwrap();
        assert_eq!(parsed.music_token, "synthetic-music-token-xyz");
    }

    #[test]
    fn music_token_refusal_is_a_plist_not_a_json_error() {
        // The exact shape Apple returned on 2026-12-02 (HTTP 200).
        let body = br#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<plist version="1.0">
<dict>
<key>pings</key>
<array/>
<key>failureType</key><string></string>
<key>customerMessage</key><string>AMD-Action:createMusicToken:SP</string>
<key>m-allowed</key><false/>
</dict>
</plist>"#;
        let err = parse_music_token(body).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("createMusicToken refused"), "{msg}");
        assert!(msg.contains("AMD-Action:createMusicToken:SP"), "{msg}");
    }

    #[test]
    fn music_token_non_refusal_garbage_stays_a_json_error() {
        let err = parse_music_token(b"<plist><dict><key>m-allowed</key><true/></dict></plist>").unwrap_err();
        assert!(matches!(err, AuthError::Json { .. }), "{err:?}");
    }

    #[test]
    fn storefront_response_parse() {
        let body = br#"{"data":[{"id":"jp","type":"storefronts","attributes":{"name":"Japan"}}],"href":"/v1/me/storefront"}"#;
        let parsed: StorefrontResponse = serde_json::from_slice(body).unwrap();
        assert_eq!(parsed.data[0].id, "jp");
        // Empty data must be an error, not a silent default.
        let empty: Result<StorefrontResponse, _> = serde_json::from_slice(br#"{"data":[]}"#);
        let parsed = empty.unwrap();
        let err = fetch_id(parsed);
        assert!(err.is_err());
    }

    fn fetch_id(parsed: StorefrontResponse) -> Result<String, AuthError> {
        parsed
            .data
            .into_iter()
            .next()
            .map(|i| i.id)
            .ok_or_else(|| AuthError::Protocol("storefront response has no data".into()))
    }

    /// Live probe (`--ignored`): can the app-token developer token (native
    /// ADI, no account) read catalog lyrics? The anonymous web token
    /// refuses with "'lyrics' entities require permissions"; the native
    /// token needs the store session (401 `verificationFailure` without
    /// it), so pre-login this documents the refusal.
    #[test]
    #[ignore = "network + native ADI"]
    fn probe_lyrics_with_api_token() {
        let state = crate::gsettings::load().ok();
        let (dsid, store) = match &state {
            Some(s) => (s.dsid.as_deref(), s.store_session.as_ref()),
            None => (None, None),
        };
        let dev = match fetch_dev_token(dsid, store) {
            Ok(t) => {
                eprintln!("api dev token: {} chars", t.len());
                t
            }
            Err(e) => {
                eprintln!("api dev token refused: {e}");
                return;
            }
        };
        let url = "https://api.music.apple.com/v1/catalog/us/songs/1488408568/lyrics";
        match crate::https::apple_agent()
            .get(url)
            .set("Authorization", &format!("Bearer {dev}"))
            .set("Origin", "https://music.apple.com")
            .call()
        {
            Ok(r) => {
                let body = read_body(r).unwrap_or_default();
                let text = String::from_utf8_lossy(&body);
                eprintln!(
                    "status 200, {} bytes, has ttml: {}",
                    body.len(),
                    text.contains("ttml")
                );
            }
            Err(ureq::Error::Status(code, r)) => {
                let body = r.into_string().unwrap_or_default();
                let head: String = body.chars().take(200).collect();
                eprintln!("status {code}, {} bytes: {head}", body.len());
            }
            Err(e) => eprintln!("transport: {e}"),
        }
    }

    /// Live probe (`--ignored`): which credential does createMusicToken
    /// take as its `assertion`? The reference client sends the developer
    /// token; this crate has sent the PET. Tries both against the stored
    /// login and prints each outcome's class and the answer's length —
    /// never a token.
    #[test]
    #[ignore = "network + stored credentials"]
    fn probe_create_music_token_assertion() {
        let state = crate::gsettings::load().expect("auth state");
        let guid = state.guid.clone();
        let dsid = state.dsid.clone();
        eprintln!("dsid: {}", dsid.as_deref().map(str::len).unwrap_or(0));
        let pet = state.pet.clone().expect("stored pet (run `amdc login` first)");
        if let Some(pair) = crate::gsa::AnisetteSource::from_env().get() {
            eprintln!("gsa pair lens: md {} md_m {} rinfo {}", pair.md.len(), pair.md_m.len(), pair.rinfo.len());
        }
        let dev = scrape_web_dev_token().expect("dev token");
        eprintln!("web dev token: {} chars", dev.len());
        eprintln!("pet: {} chars", pet.len());
        let api_dev = match fetch_dev_token(dsid.as_deref(), state.store_session.as_ref()) {
            Ok(t) => {
                eprintln!("api dev token: {} chars", t.len());
                Some(t)
            }
            Err(e) => {
                eprintln!("api dev token unavailable: {e}");
                None
            }
        };

        let mut cases: Vec<(&str, &str)> = vec![("web dev", dev.as_str())];
        if let Some(t) = &api_dev {
            cases.push(("api dev", t.as_str()));
        }
        cases.push(("pet", pet.as_str()));
        for (name, assertion) in cases {
            match fetch_music_token(
                &guid,
                assertion,
                dsid.as_deref(),
                state.store_session.as_ref(),
            ) {
                Ok(token) => eprintln!("assertion={name}: OK, music token {} chars", token.len()),
                Err(e) => eprintln!("assertion={name}: {e}"),
            }
        }
    }
}
