//! Store sign-in: the native `authenticateAccount` leg (the Android store
//! bag's `authenticateAccount` URL, `/auth/v1/native`).
//!
//! This is the exchange that mints the **store session** the media-token
//! mint needs as its account context: `createMusicToken` is signed for an
//! account (`X-Dsid`) on a store session (`X-Token`, the account cookies)
//! and refuses the PET alone with "SSL token invalid or expired".
//!
//! The flow mirrors the Android Music client:
//!
//! * `X-Apple-Store-Front`, `User-Agent`, `Accept-Language` and the current
//!   Store/AMD pair (`X-Apple-AMD-M`, `X-Apple-AMD`) on every round;
//! * plist body `{attempt, appleId, password, rmp, createSession, why, guid}`;
//! * SAP signature over the exact body;
//! * manual 302/307 redirects that re-POST the same body and carry the
//!   cookies collected on the way;
//! * a cross-storefront `SetUserAndReset` switches the storefront and
//!   retries once;
//! * `errorCode -22947` / `MZFinance.BadLogin.Configurator_message` asks
//!   for the verification code and retries with `password + code`;
//! * `failureType -5000` retries once before refusing.

use std::io::Read as _;

use crate::bag::store_bag;
use crate::AuthError;

/// The store session a successful sign-in yields: the account's store
/// identity, as account metadata + cookies.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreSession {
    /// 12-character Android store GUID the login was bound to.
    #[serde(default)]
    pub guid: Option<String>,
    /// `dsPersonId` from the account reply (store DS ID).
    pub dsid: Option<String>,
    /// `passwordToken` from the account reply (store/FairPlay account token).
    pub x_token: Option<String>,
    /// Storefront the session is bound to (`X-Set-Apple-Store-Front`, else
    /// `X-Apple-Store-Front`, else the bag storefront).
    pub store_front: Option<String>,
    /// `name=value` pairs from the response's `Set-Cookie` headers and the
    /// account reply's `cookies` dictionary.
    #[serde(default)]
    pub cookies: Vec<String>,
}

impl StoreSession {
    fn is_empty(&self) -> bool {
        self.dsid.is_none() && self.x_token.is_none() && self.cookies.is_empty()
    }
}

/// One authentication round: the response headers we keep plus the body.
struct Attempt {
    status: u16,
    dsid: Option<String>,
    x_token: Option<String>,
    /// `X-Set-Apple-Store-Front` (the storefront-switch signal).
    x_set_store_front: Option<String>,
    /// `X-Set-Apple-Store-Front`, else `X-Apple-Store-Front`.
    store_front: Option<String>,
    cookies: Vec<String>,
    body: Vec<u8>,
}

enum Verdict {
    Ok(StoreSession),
    Hsa2(String),
    SwitchStorefront(String),
    Refused(String),
    /// `failureType -5000`: the store's credentials verdict. Distinct
    /// because the reference retries it once before believing it.
    Credentials(String),
}

/// Sign in to the store with account credentials and an optional second
/// factor callback.
///
/// `two_fa` receives 401 (this crate's marker for Apple's "second factor
/// required") and returns the verification code; a second round that still
/// demands a factor, or a refused code, surfaces as
/// [`AuthError::TwoFaRequired`].
pub fn store_signin(
    user: &str,
    pass: &str,
    two_fa: &mut impl FnMut(u16) -> Result<String, AuthError>,
) -> Result<StoreSession, AuthError> {
    let bag = store_bag().map_err(AuthError::Protocol)?;
    let guid = crate::adi_online::store_device_guid().map_err(AuthError::Protocol)?;
    let agent = crate::https::apple_agent_no_redirect();
    let mut jar = CookieJar::default();
    let mut storefront = bag.storefront.clone();
    let mut code = String::new();
    let mut retried = false;
    let mut storefront_switched = false;

    loop {
        let attempt = if code.is_empty() && !retried {
            "1"
        } else {
            "2"
        };
        let secret = format!("{pass}{code}");
        let body = password_plist(user, &secret, &guid, attempt);
        let headers =
            crate::adi_online::store_login_headers(&storefront).map_err(AuthError::Protocol)?;
        let a = send_auth(
            &agent,
            &bag.authenticate_account,
            &body,
            &headers,
            &[],
            &mut jar,
        )?;
        match classify(&a, &storefront, None, !storefront_switched)? {
            Verdict::Ok(mut session) => {
                session.guid = Some(guid);
                return Ok(session);
            }
            Verdict::SwitchStorefront(next) => {
                storefront = next;
                storefront_switched = true;
                // Avoid re-submitting an already-consumed code; a fresh
                // challenge is issued if Apple still wants 2FA.
                code.clear();
            }
            Verdict::Hsa2(msg) => {
                if !code.is_empty() {
                    return Err(AuthError::TwoFaRequired);
                }
                eprintln!("amdc: store sign-in requires a verification code: {msg}");
                let raw = two_fa(401)?;
                if raw.trim().is_empty() {
                    return Err(AuthError::TwoFaRequired);
                }
                code = clean_code(&raw)?;
            }
            Verdict::Credentials(msg) => {
                if !retried && code.is_empty() {
                    retried = true;
                } else {
                    return Err(AuthError::Protocol(msg));
                }
            }
            Verdict::Refused(msg) => return Err(AuthError::Protocol(msg)),
        }
    }
}

/// Silent store sign-in with the account's PET in the password slot —
/// the reference's `login_with_pet` (`credentialSource 5`,
/// `isSilentAuthentication false`, `X-DSID`). The Media & Purchases
/// password is only needed when Apple refuses this.
pub fn store_signin_pet(user: &str, pet: &str, dsid: &str) -> Result<StoreSession, AuthError> {
    let bag = store_bag().map_err(AuthError::Protocol)?;
    let guid = crate::adi_online::store_device_guid().map_err(AuthError::Protocol)?;
    let agent = crate::https::apple_agent_no_redirect();
    let mut jar = CookieJar::default();
    let body = pet_plist(user, pet, &guid);
    let headers =
        crate::adi_online::store_login_headers(&bag.storefront).map_err(AuthError::Protocol)?;
    let extra = [("X-DSID", dsid.to_string())];
    let a = send_auth(
        &agent,
        &bag.authenticate_account,
        &body,
        &headers,
        &extra,
        &mut jar,
    )?;
    match classify(&a, &bag.storefront, Some(dsid), false)? {
        Verdict::Ok(mut session) => {
            session.guid = Some(guid);
            Ok(session)
        }
        Verdict::Hsa2(m) => Err(AuthError::Protocol(format!(
            "PET store sign-in wants a second factor: {m}"
        ))),
        Verdict::SwitchStorefront(m) | Verdict::Refused(m) | Verdict::Credentials(m) => {
            Err(AuthError::Protocol(m))
        }
    }
}

fn password_plist(user: &str, secret: &str, guid: &str, attempt: &str) -> Vec<u8> {
    let mut body = plist::Dictionary::new();
    body.insert("attempt".into(), plist::Value::String(attempt.into()));
    body.insert("appleId".into(), plist::Value::String(user.into()));
    body.insert("password".into(), plist::Value::String(secret.into()));
    body.insert("rmp".into(), plist::Value::String("0".into()));
    body.insert("createSession".into(), plist::Value::String("true".into()));
    body.insert("why".into(), plist::Value::String("signIn".into()));
    body.insert("guid".into(), plist::Value::String(guid.into()));
    encode_plist(&body)
}

fn pet_plist(user: &str, pet: &str, guid: &str) -> Vec<u8> {
    // Android native PET payload (no macOS-only passwordSettings /
    // deviceOffersCheck fields, no X-Apple-Tz).
    let mut body = plist::Dictionary::new();
    body.insert("attempt".into(), plist::Value::String("1".into()));
    body.insert("createSession".into(), plist::Value::String("true".into()));
    body.insert("credentialSource".into(), plist::Value::Integer(5.into()));
    body.insert("guid".into(), plist::Value::String(guid.into()));
    body.insert(
        "isSilentAuthentication".into(),
        plist::Value::Boolean(false),
    );
    body.insert("password".into(), plist::Value::String(pet.into()));
    body.insert("rmp".into(), plist::Value::String("0".into()));
    body.insert("appleId".into(), plist::Value::String(user.into()));
    body.insert("why".into(), plist::Value::String("signIn".into()));
    encode_plist(&body)
}

fn encode_plist(body: &plist::Dictionary) -> Vec<u8> {
    let mut xml = Vec::new();
    plist::Value::Dictionary(body.clone())
        .to_writer_xml(&mut xml)
        .expect("plist serialization of a string dictionary cannot fail");
    xml
}

fn clean_code(raw: &str) -> Result<String, AuthError> {
    let code: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        Ok(code)
    } else {
        Err(AuthError::Protocol(
            "the verification code must contain six digits".into(),
        ))
    }
}

/// POST one auth plist, re-POSTing across up to three 302/307 redirects
/// only on the original HTTPS origin, with a cookie jar shared by the sign-in.
fn send_auth(
    agent: &ureq::Agent,
    url: &str,
    body: &[u8],
    headers: &[(&'static str, String)],
    extra: &[(&'static str, String)],
    jar: &mut CookieJar,
) -> Result<Attempt, AuthError> {
    let signature = match crate::sap_online::sign(body) {
        Ok(sig) => Some(sig),
        Err(e) => {
            eprintln!("amdc: SAP signature unavailable: {e}");
            None
        }
    };
    let original_url = url.to_string();
    let mut url = original_url.clone();
    let mut redirects = 0u32;
    loop {
        let mut request = agent
            .post(&url)
            .set("Content-Type", "application/x-apple-plist")
            .set("Accept", "*/*");
        for (name, value) in headers.iter().chain(extra.iter()) {
            request = request.set(name, value);
        }
        let cookie_header = jar.header_for(&url);
        if !cookie_header.is_empty() {
            request = request.set("Cookie", &cookie_header);
        }
        if let Some(sig) = &signature {
            request = request.set("X-Apple-ActionSignature", sig);
        }
        let resp = match request.send_bytes(body) {
            Ok(r) => r,
            // A refusal is usually a 4xx carrying the plist anyway.
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(AuthError::Http(Box::new(e))),
        };
        let status = resp.status();
        let location = resp.header("location").map(str::to_string);
        let dsid = resp.header("x-dsid").map(str::to_string);
        let x_token = resp.header("x-token").map(str::to_string);
        let x_set_store_front = resp
            .header("x-set-apple-store-front")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let store_front = x_set_store_front.clone().or_else(|| {
            resp.header("x-apple-store-front")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
        let set_cookies: Vec<String> = resp
            .all("set-cookie")
            .iter()
            .map(|value| (*value).to_string())
            .collect();
        jar.update_from_headers(&url, &set_cookies);

        if status == 302 || status == 307 {
            redirects += 1;
            let location = location.unwrap_or_default();
            if location.trim().is_empty() {
                return Err(AuthError::Protocol(
                    "store authentication redirect is missing Location".into(),
                ));
            }
            if redirects > 3 {
                return Err(AuthError::Protocol(
                    "too many store authentication redirects".into(),
                ));
            }
            url = resolve_redirect(&url, &original_url, location.trim()).map_err(|reason| {
                AuthError::Protocol(format!(
                    "store authentication redirect rejected ({reason}): {location}"
                ))
            })?;
            continue;
        }
        if status != 200 {
            return Err(AuthError::Protocol(format!(
                "store authentication HTTP {status}"
            )));
        }
        let body = read_body(resp)?;
        return Ok(Attempt {
            status,
            dsid,
            x_token,
            x_set_store_front,
            store_front,
            cookies: jar.to_pairs(),
            body,
        });
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Origin {
    host: String,
    port: u16,
}

fn origin(url: &str) -> Option<Origin> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return None;
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']')?;
        let port = match suffix {
            "" => 443,
            port => port.strip_prefix(':')?.parse().ok()?,
        };
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return None;
        }
        (host, port.parse().ok()?)
    } else {
        (authority, 443)
    };
    if host.is_empty() {
        return None;
    }
    Some(Origin {
        host: host.to_ascii_lowercase(),
        port,
    })
}

fn resolve_redirect(base: &str, original: &str, location: &str) -> Result<String, &'static str> {
    let original = origin(original).ok_or("invalid original authentication URL")?;
    let next = if let Some((scheme, _)) = location.split_once("://") {
        if !scheme.eq_ignore_ascii_case("https") {
            return Err("only HTTPS redirects are allowed");
        }
        location.to_string()
    } else if location.starts_with('/') {
        let (scheme, rest) = base
            .split_once("://")
            .ok_or("invalid current authentication URL")?;
        if !scheme.eq_ignore_ascii_case("https") {
            return Err("only HTTPS redirects are allowed");
        }
        let authority = rest
            .split(['/', '?', '#'])
            .next()
            .ok_or("invalid current authentication URL")?;
        format!("https://{authority}{location}")
    } else {
        return Err("Location must be an absolute HTTPS URL or an absolute path");
    };
    let next_origin = origin(&next).ok_or("invalid HTTPS URL")?;
    if next_origin != original || origin(base).as_ref() != Some(&original) {
        return Err("redirect must remain on the original host and port");
    }
    Ok(next)
}

/// Decide what one round means: success, a second factor, a storefront
/// switch, or a refusal.
///
/// `expected_dsid`: `None` for password sign-in; `Some(dsid)` for PET
/// sign-in, which requires the returned DS ID to match.
/// `allow_switch`: false once the cross-storefront retry has been used.
fn classify(
    a: &Attempt,
    current_storefront: &str,
    expected_dsid: Option<&str>,
    allow_switch: bool,
) -> Result<Verdict, AuthError> {
    let dict = decode_store_dict(&a.body);
    if let Some(d) = dict {
        let action = d.get("action").and_then(plist::Value::as_dictionary);
        let action_kind = action
            .and_then(|a| a.get("kind"))
            .and_then(plist::Value::as_string)
            .unwrap_or("");
        let m_allowed = d.get("m-allowed").and_then(plist::Value::as_boolean);
        let dsid = scalar(d.get("dsPersonId")).unwrap_or_default();
        let password_token = scalar(d.get("passwordToken")).unwrap_or_default();
        let status_zero = d.get("status").and_then(plist::Value::as_signed_integer) == Some(0);

        let accepted = match expected_dsid {
            Some(expected) => {
                let status_ok = status_zero;
                let android_ok = m_allowed == Some(true) && action_kind == "SetUserAndReset";
                (status_ok || android_ok) && dsid == expected && !password_token.is_empty()
            }
            None => {
                m_allowed == Some(true)
                    && (action_kind == "SetUserAndReset" || action_kind.is_empty())
                    && !dsid.is_empty()
                    && !password_token.is_empty()
            }
        };
        if accepted {
            let mut cookies = a.cookies.clone();
            merge_body_cookies(&mut cookies, d.get("cookies"));
            let store_front = a
                .store_front
                .clone()
                .unwrap_or_else(|| current_storefront.to_string());
            return Ok(Verdict::Ok(StoreSession {
                guid: None,
                dsid: Some(dsid),
                x_token: Some(password_token),
                store_front: Some(store_front),
                cookies,
            }));
        }

        let failure = scalar(d.get("failureType")).unwrap_or_default();
        let error_code = scalar(d.get("errorCode")).unwrap_or_default();
        let customer = scalar(d.get("customerMessage")).unwrap_or_default();
        let next_front = a.x_set_store_front.clone().unwrap_or_default();

        if allow_switch
            && action_kind == "SetUserAndReset"
            && failure.is_empty()
            && error_code.is_empty()
            && !next_front.is_empty()
            && next_front != current_storefront
        {
            return Ok(Verdict::SwitchStorefront(next_front));
        }

        let lower = customer.to_ascii_lowercase();
        let wants_code = error_code == "-22947"
            || (failure.is_empty() && customer == "MZFinance.BadLogin.Configurator_message")
            || failure == "2"
            || lower.contains("verification code")
            || lower.contains("two-factor")
            || lower.contains("two factor")
            || lower.contains("trusted device")
            || lower.contains("security code");
        if wants_code {
            return Ok(Verdict::Hsa2(if customer.is_empty() {
                format!("failureType {failure}, errorCode {error_code}")
            } else {
                customer
            }));
        }

        let message = format_rejection(
            &d,
            a,
            &failure,
            &error_code,
            action_kind,
            &dsid,
            expected_dsid,
        );
        if failure == "-5000" {
            return Ok(Verdict::Credentials(message));
        }
        return Ok(Verdict::Refused(message));
    }

    // No body dictionary (empty body, HTML error page): the headers are
    // then the only possible session evidence.
    if (200..300).contains(&a.status) {
        let session = StoreSession {
            guid: None,
            dsid: a.dsid.clone(),
            x_token: a.x_token.clone(),
            store_front: a
                .store_front
                .clone()
                .or_else(|| Some(current_storefront.to_string())),
            cookies: a.cookies.clone(),
        };
        if !session.is_empty() {
            return Ok(Verdict::Ok(session));
        }
    }
    Ok(Verdict::Refused(format!(
        "store sign-in refused: HTTP {}: {}",
        a.status,
        body_snippet(&a.body)
    )))
}

fn format_rejection(
    d: &plist::Dictionary,
    a: &Attempt,
    failure: &str,
    error_code: &str,
    action_kind: &str,
    dsid: &str,
    expected_dsid: Option<&str>,
) -> String {
    let mut parts = vec![format!(
        "failureType {}",
        if failure.is_empty() { "-" } else { failure }
    )];
    if !error_code.is_empty() {
        parts.push(format!("errorCode {error_code}"));
    }
    if let Some(customer) = scalar(d.get("customerMessage")) {
        parts.push(format!("customer {customer}"));
    }
    if !action_kind.is_empty() {
        parts.push(format!("action {action_kind}"));
    }
    let m_allowed = d.get("m-allowed").and_then(plist::Value::as_boolean);
    if m_allowed == Some(false) {
        parts.push("m-allowed=false".into());
    } else if action_kind == "SetUserAndReset" {
        let mut missing = Vec::new();
        if m_allowed != Some(true) {
            missing.push("m-allowed");
        }
        if dsid.is_empty() {
            missing.push("dsPersonId");
        }
        if expected_dsid.is_some() && !dsid.is_empty() && expected_dsid != Some(dsid) {
            parts.push("dsid-mismatch".into());
        }
        if scalar(d.get("passwordToken")).is_none() {
            missing.push("passwordToken");
        }
        if !missing.is_empty() {
            parts.push(format!("missing {}", missing.join("/")));
        }
    }
    if let Some(status) = d.get("status").and_then(scalar_value) {
        if status != "0" {
            parts.push(format!("status {status}"));
        }
    }
    if let Some(dialog) = d.get("dialog").and_then(plist::Value::as_dictionary) {
        if let Some(kind) = dialog
            .get("kind")
            .or_else(|| dialog.get("type"))
            .and_then(plist::Value::as_string)
        {
            parts.push(format!("dialog {kind}"));
        }
    }
    parts.push(format!("body {}", body_snippet(&a.body)));
    format!("store sign-in refused: {}", parts.join(", "))
}

/// Merge the reply's `cookies` dictionary (`name -> {value: ...}`) into
/// the session pair list.
fn merge_body_cookies(cookies: &mut Vec<String>, body_cookies: Option<&plist::Value>) {
    let Some(dict) = body_cookies.and_then(plist::Value::as_dictionary) else {
        return;
    };
    for (name, entry) in dict {
        let Some(value) = entry
            .as_dictionary()
            .and_then(|d| d.get("value"))
            .and_then(plist::Value::as_string)
            .filter(|v| !v.is_empty())
        else {
            continue;
        };
        if let Some(existing) = cookies
            .iter_mut()
            .find(|pair| pair.split_once('=').is_some_and(|(n, _)| n == name))
        {
            *existing = format!("{name}={value}");
        } else {
            cookies.push(format!("{name}={value}"));
        }
    }
}

/// Decode a JSON or XML/binary plist store reply into a dictionary.
fn decode_store_dict(body: &[u8]) -> Option<plist::Dictionary> {
    let first = body.iter().copied().find(|b| !b.is_ascii_whitespace())?;
    if first == b'{' || first == b'[' {
        let value: serde_json::Value = serde_json::from_slice(body).ok()?;
        return json_to_plist(&value)?.as_dictionary().cloned();
    }
    if first == b'<' || body.starts_with(b"bplist") {
        return plist::from_bytes::<plist::Value>(body)
            .ok()?
            .as_dictionary()
            .cloned();
    }
    None
}

fn json_to_plist(value: &serde_json::Value) -> Option<plist::Value> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(b) => Some(plist::Value::Boolean(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(plist::Value::Integer(i.into()))
            } else if let Some(u) = n.as_u64() {
                Some(plist::Value::Integer(u.into()))
            } else {
                n.as_f64().map(plist::Value::Real)
            }
        }
        serde_json::Value::String(s) => Some(plist::Value::String(s.clone())),
        serde_json::Value::Array(items) => Some(plist::Value::Array(
            items.iter().filter_map(json_to_plist).collect(),
        )),
        serde_json::Value::Object(map) => {
            let mut dict = plist::Dictionary::new();
            for (key, value) in map {
                if let Some(value) = json_to_plist(value) {
                    dict.insert(key.clone(), value);
                }
            }
            Some(plist::Value::Dictionary(dict))
        }
    }
}

/// A plist scalar rendered as a string (DS IDs and codes come as either
/// strings or integers).
fn scalar(value: Option<&plist::Value>) -> Option<String> {
    let value = value?;
    match value {
        plist::Value::String(s) if !s.is_empty() => Some(s.trim().to_string()),
        plist::Value::Integer(_) => value
            .as_signed_integer()
            .map(|v| v.to_string())
            .or_else(|| value.as_unsigned_integer().map(|v| v.to_string())),
        _ => None,
    }
}

fn scalar_value(value: &plist::Value) -> Option<String> {
    scalar(Some(value))
}

fn body_snippet(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .chars()
        .take(300)
        .collect::<String>()
        .trim()
        .to_string()
}

fn read_body(resp: ureq::Response) -> Result<Vec<u8>, AuthError> {
    let mut buf = Vec::new();
    resp.into_reader()
        .read_to_end(&mut buf)
        .map_err(AuthError::HttpRead)?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Cookie jar
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Cookie {
    name: String,
    value: String,
    domain: String,
    path: String,
}

#[derive(Default, Clone, Debug)]
struct CookieJar {
    cookies: Vec<Cookie>,
}

impl CookieJar {
    fn update_from_headers(&mut self, url: &str, set_cookies: &[String]) {
        let (host, path) = host_path(url);
        for raw in set_cookies {
            let mut parts = raw.split(';').map(str::trim);
            let Some(pair) = parts.next() else {
                continue;
            };
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if name.is_empty() || value.is_empty() {
                continue;
            }
            let mut cookie = Cookie {
                name: name.to_string(),
                value: value.to_string(),
                domain: host.to_string(),
                path: path.to_string(),
            };
            for attr in parts {
                let Some((k, v)) = attr.split_once('=') else {
                    continue;
                };
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                if k == "domain" && !v.is_empty() {
                    cookie.domain = v.trim_start_matches('.').to_string();
                } else if k == "path" && !v.is_empty() {
                    cookie.path = v.to_string();
                }
            }
            self.upsert(cookie);
        }
    }

    fn upsert(&mut self, cookie: Cookie) {
        if let Some(existing) = self
            .cookies
            .iter_mut()
            .find(|c| c.name == cookie.name && c.domain.eq_ignore_ascii_case(&cookie.domain))
        {
            *existing = cookie;
        } else {
            self.cookies.push(cookie);
        }
    }

    fn header_for(&self, url: &str) -> String {
        let (host, path) = host_path(url);
        let mut matching: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| {
                let domain = c.domain.trim_start_matches('.').to_ascii_lowercase();
                let host = host.to_ascii_lowercase();
                (host == domain || host.ends_with(&format!(".{domain}")))
                    && path.starts_with(&c.path)
            })
            .collect();
        matching.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
        matching
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn to_pairs(&self) -> Vec<String> {
        self.cookies
            .iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect()
    }
}

fn host_path(url: &str) -> (&str, &str) {
    let after = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let (host_port, path) = match after.find('/') {
        Some(i) => (&after[..i], &after[i..]),
        None => (after, "/"),
    };
    let host = host_port
        .split_once('@')
        .map(|(_, h)| h)
        .unwrap_or(host_port);
    let host = host.split(':').next().unwrap_or(host);
    (host, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classify_body(body: &str, status: u16) -> Verdict {
        classify(
            &Attempt {
                status,
                dsid: None,
                x_token: None,
                x_set_store_front: None,
                store_front: None,
                cookies: Vec::new(),
                body: body.as_bytes().to_vec(),
            },
            "143441-1,29",
            None,
            false,
        )
        .unwrap()
    }

    #[test]
    fn success_reads_ds_person_id() {
        let body = r#"<plist version="1.0"><dict>
            <key>dsPersonId</key><string>1234567890</string>
            <key>passwordToken</key><string>pt-abc</string>
            <key>m-allowed</key><true/>
            <key>action</key><dict><key>kind</key><string>SetUserAndReset</string></dict>
        </dict></plist>"#;
        match classify_body(body, 200) {
            Verdict::Ok(s) => {
                assert_eq!(s.dsid.as_deref(), Some("1234567890"));
                assert_eq!(s.x_token.as_deref(), Some("pt-abc"));
                assert_eq!(s.store_front.as_deref(), Some("143441-1,29"));
            }
            Verdict::Hsa2(m)
            | Verdict::SwitchStorefront(m)
            | Verdict::Refused(m)
            | Verdict::Credentials(m) => panic!("classified as refusal: {m}"),
        }
    }

    #[test]
    fn direct_native_confirmation_without_action_is_accepted() {
        let body = r#"<plist version="1.0"><dict>
            <key>dsPersonId</key><string>1234567890</string>
            <key>passwordToken</key><string>pt-abc</string>
            <key>m-allowed</key><true/>
        </dict></plist>"#;
        assert!(matches!(classify_body(body, 200), Verdict::Ok(_)));
    }

    #[test]
    fn hsa2_demand_is_a_second_factor_not_a_refusal() {
        let body = r#"<plist version="1.0"><dict>
            <key>failureType</key><string>2</string>
            <key>customerMessage</key><string>Enter the verification code sent to your trusted device.</string>
        </dict></plist>"#;
        assert!(matches!(classify_body(body, 200), Verdict::Hsa2(_)));
    }

    #[test]
    fn native_2fa_code_error_is_a_second_factor() {
        let body = r#"<plist version="1.0"><dict>
            <key>errorCode</key><string>-22947</string>
            <key>customerMessage</key><string>MZFinance.BadLogin.Configurator_message</string>
        </dict></plist>"#;
        assert!(matches!(classify_body(body, 200), Verdict::Hsa2(_)));
    }

    #[test]
    fn wrong_password_is_a_refusal() {
        let body = r#"<plist version="1.0"><dict>
            <key>failureType</key><string>8</string>
            <key>customerMessage</key><string>The Apple ID or password was entered incorrectly.</string>
        </dict></plist>"#;
        assert!(matches!(classify_body(body, 200), Verdict::Refused(_)));
    }

    #[test]
    fn failure_5000_is_the_credentials_verdict() {
        let body = r#"<plist version="1.0"><dict>
            <key>failureType</key><string>-5000</string>
            <key>customerMessage</key><string>Authentication failed.</string>
        </dict></plist>"#;
        assert!(matches!(classify_body(body, 200), Verdict::Credentials(_)));
    }

    #[test]
    fn json_reply_is_supported() {
        let body = r#"{"dsPersonId":"42","passwordToken":"tok","m-allowed":true,
            "action":{"kind":"SetUserAndReset"}}"#;
        match classify_body(body, 200) {
            Verdict::Ok(s) => {
                assert_eq!(s.dsid.as_deref(), Some("42"));
                assert_eq!(s.x_token.as_deref(), Some("tok"));
            }
            _ => panic!("JSON reply not classified as success"),
        }
    }

    #[test]
    fn pet_requires_matching_dsid_and_status_zero_or_android_action() {
        let body = r#"<plist version="1.0"><dict>
            <key>status</key><integer>0</integer>
            <key>dsPersonId</key><string>42</string>
            <key>passwordToken</key><string>tok</string>
        </dict></plist>"#;
        let a = Attempt {
            status: 200,
            dsid: None,
            x_token: None,
            x_set_store_front: None,
            store_front: None,
            cookies: Vec::new(),
            body: body.as_bytes().to_vec(),
        };
        assert!(matches!(
            classify(&a, "143441-1,29", Some("42"), false).unwrap(),
            Verdict::Ok(_)
        ));
        assert!(matches!(
            classify(&a, "143441-1,29", Some("43"), false).unwrap(),
            Verdict::Refused(_)
        ));
    }

    #[test]
    fn header_only_success_is_kept() {
        let verdict = classify(
            &Attempt {
                status: 200,
                dsid: Some("42".into()),
                x_token: Some("tok".into()),
                x_set_store_front: None,
                store_front: None,
                cookies: vec!["myacinfo=abc".into()],
                body: Vec::new(),
            },
            "143441-1,29",
            None,
            false,
        )
        .unwrap();
        match verdict {
            Verdict::Ok(s) => assert_eq!(s.cookies, vec!["myacinfo=abc".to_string()]),
            _ => panic!("header-only success not recognized"),
        }
    }

    #[test]
    fn session_material_with_non_2xx_is_not_a_success() {
        let body = r#"<plist version="1.0"><dict>
            <key>dsPersonId</key><string>1234567890</string>
            <key>passwordToken</key><string>pt-abc</string>
        </dict></plist>"#;
        let a = Attempt {
            status: 401,
            dsid: Some("1234567890".into()),
            x_token: Some("pt-abc".into()),
            x_set_store_front: None,
            store_front: None,
            cookies: Vec::new(),
            body: body.as_bytes().to_vec(),
        };
        assert!(matches!(
            classify(&a, "143441-1,29", None, false).unwrap(),
            Verdict::Refused(_)
        ));
    }

    #[test]
    fn storefront_switch_is_detected_once() {
        let body = r#"<plist version="1.0"><dict>
            <key>action</key><dict><key>kind</key><string>SetUserAndReset</string></dict>
        </dict></plist>"#;
        let a = Attempt {
            status: 200,
            dsid: None,
            x_token: None,
            x_set_store_front: Some("143480-2,31".into()),
            store_front: Some("143480-2,31".into()),
            cookies: Vec::new(),
            body: body.as_bytes().to_vec(),
        };
        assert!(matches!(
            classify(&a, "143441-1,29", None, true).unwrap(),
            Verdict::SwitchStorefront(next) if next == "143480-2,31"
        ));
        assert!(matches!(
            classify(&a, "143441-1,29", None, false).unwrap(),
            Verdict::Refused(_)
        ));
    }

    #[test]
    fn redirect_resolution_allows_only_original_https_origin() {
        let original = "https://auth.itunes.apple.com/auth/v1/native";
        assert_eq!(
            resolve_redirect(original, original, "/foo/bar").as_deref(),
            Ok("https://auth.itunes.apple.com/foo/bar")
        );
        assert_eq!(
            resolve_redirect(original, original, "https://AUTH.ITUNES.APPLE.COM:443/y").as_deref(),
            Ok("https://AUTH.ITUNES.APPLE.COM:443/y")
        );
        assert_eq!(
            resolve_redirect(original, original, "http://auth.itunes.apple.com/y"),
            Err("only HTTPS redirects are allowed")
        );
        assert_eq!(
            resolve_redirect(original, original, "https://evil.example/y"),
            Err("redirect must remain on the original host and port")
        );
        assert_eq!(
            resolve_redirect(original, original, "https://auth.itunes.apple.com:444/y"),
            Err("redirect must remain on the original host and port")
        );
        assert!(resolve_redirect(original, original, "relative").is_err());
        assert!(
            resolve_redirect(original, original, "https://user@auth.itunes.apple.com/y").is_err()
        );

        let redirected = "https://evil.example/auth/v2";
        assert_eq!(
            resolve_redirect(redirected, original, "/still-original"),
            Err("redirect must remain on the original host and port")
        );
    }

    /// Live probe (`--ignored`): how does the native auth edge answer a
    /// deliberately invalid account? Prints status, the session-relevant
    /// response headers and a body snippet — never any real credentials
    /// (the probe sends a fixed non-account address).
    #[test]
    #[ignore = "network"]
    fn probe_store_signin_shape() {
        let bag = store_bag().expect("store bag");
        let guid = crate::adi_online::store_device_guid().expect("store profile guid");
        eprintln!("guid len: {}", guid.len());
        eprintln!("bag storefront: {}", bag.storefront);
        eprintln!("auth url: {}", bag.authenticate_account);
        let body = password_plist(
            "amdc-probe2@example.invalid",
            "not-a-real-password",
            &guid,
            "1",
        );
        let headers =
            crate::adi_online::store_login_headers(&bag.storefront).expect("store headers");
        let agent = crate::https::apple_agent_no_redirect();
        let mut jar = CookieJar::default();
        match send_auth(
            &agent,
            &bag.authenticate_account,
            &body,
            &headers,
            &[],
            &mut jar,
        ) {
            Ok(a) => {
                eprintln!("status: {}", a.status);
                eprintln!(
                    "x-dsid {} x-token {} store-front {} cookies {}",
                    a.dsid.as_deref().map(str::len).unwrap_or(0),
                    a.x_token.as_deref().map(str::len).unwrap_or(0),
                    a.store_front.is_some(),
                    a.cookies.len()
                );
                eprintln!("body: {}", body_snippet(&a.body));
            }
            Err(e) => eprintln!("error: {e}"),
        }
    }

    /// Live probe (`--ignored`): which verdict is which. The same
    /// bogus-account body is posted with the Store/AMD headers and with no
    /// identity headers at all. The AMD chain gates the account
    /// evaluation: with it Apple answers the credential verdict (-5000);
    /// without it Apple answers the identity verdict (AMD-Action::SP).
    #[test]
    #[ignore = "network"]
    fn probe_store_signin_identity_variants() {
        const GUID16: &str = "0123456789ABCDEF";
        let bag = store_bag().expect("store bag");
        fn post(url: &str, headers: &[(&'static str, String)], guid: Option<&str>) -> String {
            let mut body = plist::Dictionary::new();
            body.insert(
                "appleId".into(),
                plist::Value::String("amdc-probe2@example.invalid".into()),
            );
            body.insert(
                "password".into(),
                plist::Value::String("not-a-real-password".into()),
            );
            body.insert("attempt".into(), plist::Value::String("1".into()));
            body.insert("createSession".into(), plist::Value::String("true".into()));
            body.insert("rmp".into(), plist::Value::String("0".into()));
            body.insert("why".into(), plist::Value::String("signIn".into()));
            if let Some(guid) = guid {
                body.insert("guid".into(), plist::Value::String(guid.into()));
            }
            let xml = encode_plist(&body);
            let mut req = crate::https::apple_agent_no_redirect()
                .post(url)
                .set("Content-Type", "application/x-apple-plist")
                .set("Accept", "*/*");
            for (name, value) in headers {
                req = req.set(name, value);
            }
            match req.send_bytes(&xml) {
                Ok(r) => {
                    let s = r.status();
                    let snippet = read_body(r)
                        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                        .unwrap_or_default();
                    format!("HTTP {s}: {}", body_snippet(snippet.as_bytes()))
                }
                Err(ureq::Error::Status(code, r)) => {
                    let text = r.into_string().unwrap_or_default();
                    format!("HTTP {code}: {text}")
                }
                Err(e) => format!("transport: {e}"),
            }
        }
        let amd = crate::adi_online::store_login_headers(&bag.storefront).unwrap_or_default();
        eprintln!(
            "(a) android amd: {}",
            post(&bag.authenticate_account, &amd, Some(GUID16))
        );
        let mut ua_amd = amd.clone();
        ua_amd.push((
            "X-Apple-Client-Application",
            "com.apple.android.music".to_string(),
        ));
        eprintln!(
            "(u) android amd+clientapp: {}",
            post(&bag.authenticate_account, &ua_amd, Some(GUID16))
        );
        let mut bare = vec![
            ("User-Agent", crate::bag::STORE_AGENT.to_string()),
            ("Accept-Language", crate::bag::STORE_LANGUAGE.to_string()),
        ];
        bare.push(("X-Apple-Store-Front", bag.storefront.clone()));
        eprintln!(
            "(b) none: {}",
            post(&bag.authenticate_account, &bare, Some(GUID16))
        );
    }
}
