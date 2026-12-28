//! FairPlay key client: SPC → Apple's `/music/fps` endpoint → CKC →
//! content key.
//!
//! Request shape mirrors the Music Android client:
//! `POST https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps`
//! with the JSON envelope `{"guid": ..., "adamId": ..., "spc": ...,
//! "keyUri": ...}`. Online playback keys omit `offline`; sending
//! `"offline": "true"` asks for an offline lease and this endpoint
//! rejects that request with status `-1004`. Failures surface the server
//! status/body via [`FpError::Server`] for live-fire diagnosis.

use crate::kotone::ckc as kotone_ckc;
use crate::kotone::container as kotone_container;
use crate::kotone::generator;
use crate::{ContentKey, FpError};
use base64::Engine;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Apple Music's FairPlay key-delivery endpoint (`/music/fps`).
pub const FPSAC_URL: &str = "https://play.itunes.apple.com/WebObjects/MZPlay.woa/music/fps";

/// Fallback Android Music user agent; callers normally override it with
/// the Store session's own `User-Agent` via [`FpsClient::with_header`].
const FPS_USER_AGENT: &str = "Music/5.0.2 Android/10 model/Pixel 8 build/7663313 (dt:66)";

const FPS_DEBUG_ENV: &str = "AM_FP_DEBUG";
const SERVER_BODY_LIMIT: usize = 4096;
static DEBUG_RESPONSE_SEQ: AtomicU64 = AtomicU64::new(0);

fn content_key_envelope(guid: &str, adam_id: &str, spc_b64: &str, key_uri: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "guid": guid,
        "adamId": adam_id,
        "spc": spc_b64,
        "keyUri": key_uri,
    }))
    .expect("JSON envelope is always serializable")
}

fn truncate_server_body(body: String) -> String {
    if body.len() <= SERVER_BODY_LIMIT {
        return body;
    }
    let mut end = SERVER_BODY_LIMIT;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &body[..end])
}

/// Raw responses require `AM_FP_DEBUG=1`; `AM_DEBUG_DIR` only selects
/// their directory. Unique names prevent concurrent requests from
/// overwriting one another, and write failures reach the caller.
fn write_debug_response_with_env(
    kind: &str,
    body: &str,
    enabled: Option<OsString>,
    debug_dir: Option<OsString>,
) -> Result<(), FpError> {
    if enabled.as_deref() != Some(OsStr::new("1")) {
        return Ok(());
    }
    let dir = debug_dir
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let sequence = DEBUG_RESPONSE_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!(
        "fps_resp_{kind}_{timestamp}_{}_{sequence}.txt",
        std::process::id()
    ));
    std::fs::write(&path, body).map_err(|error| {
        FpError::BadResponse(format!(
            "failed to write FairPlay debug response {}: {error}",
            path.display()
        ))
    })?;
    Ok(())
}

fn write_debug_response(kind: &str, body: &str) -> Result<(), FpError> {
    write_debug_response_with_env(
        kind,
        body,
        std::env::var_os(FPS_DEBUG_ENV),
        std::env::var_os("AM_DEBUG_DIR"),
    )
}

type BodySigner = Box<dyn Fn(&[u8]) -> Result<String, String> + Send + Sync>;

/// FairPlay SAP client: builds an SPC per key request, posts it to the
/// fpsac endpoint, and unwraps the returned CKC into the plaintext
/// content key.
pub struct FpsClient {
    /// FairPlay certificate chain DER (decoded from `FPS_CERT_B64`).
    cert_der: Vec<u8>,
    /// Session tokens retained for the endpoint families that take
    /// them as parameters (the fpsac POST itself rides the X-Token
    /// envelope, §146).
    #[allow(dead_code)]
    endpoint: String,
    agent: ureq::Agent,
    /// Extra headers attached verbatim (live AMD pair etc.).
    extra_headers: Vec<(String, String)>,
    /// Device GUID (16-char hex) for the request envelope.
    guid: String,
    /// Optional `X-Apple-ActionSignature` signer over the exact wire body.
    signer: Option<BodySigner>,
}
impl FpsClient {
    fn base_request(&self) -> ureq::Request {
        let mut req = self
            .agent
            .post(&self.endpoint)
            .set("Content-Type", "application/json")
            .set("User-Agent", FPS_USER_AGENT)
            .set("Accept-Language", "en-US");
        for (k, v) in &self.extra_headers {
            req = req.set(k, v);
        }
        req
    }

    /// Build a client for Apple's production fpsac endpoint using the
    /// supplied FairPlay certificate.
    ///
    /// * `fps_cert_b64` — base64 DER of the FairPlay server certificate
    ///   chain (pass [`crate::FPS_CERT_B64`]).
    ///
    /// SPC generation is self-contained: it derives the session key from
    /// the client's own `DFunction(R2)` output and does not require the
    /// Apple client ASK.
    pub fn new(fps_cert_b64: &str) -> Result<Self, FpError> {
        let cert_der = base64::engine::general_purpose::STANDARD
            .decode(fps_cert_b64.trim())
            .map_err(|e| FpError::BadCert(format!("certificate is not base64: {e}")))?;
        kotone_container::select_leaf_cert(&cert_der, true).map_err(FpError::BadCert)?;
        let mut builder = ureq::AgentBuilder::new()
            .resolver(am_auth::https::ResilientResolver)
            .timeout_connect(std::time::Duration::from_secs(15))
            .timeout_read(std::time::Duration::from_secs(30))
            .user_agent("am-fp/0.1");
        if let Some(proxy) = am_auth::https::env_proxy() {
            builder = builder.proxy(proxy);
        }
        Ok(Self {
            cert_der,
            endpoint: FPSAC_URL.to_string(),
            agent: builder.build(),
            extra_headers: Vec::new(),
            guid: String::new(),
            signer: None,
        })
    }

    /// Attach a signer for the Store `X-Apple-ActionSignature` header.
    /// The closure receives the exact JSON body bytes sent on the wire.
    pub fn with_signer(
        mut self,
        signer: impl Fn(&[u8]) -> Result<String, String> + Send + Sync + 'static,
    ) -> Self {
        self.signer = Some(Box::new(signer));
        self
    }

    /// Override the fpsac endpoint (tests / alternative environments).
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// Attach an extra request header (e.g. the live AMD machine-data
    /// pair from the anisette bridge).
    pub fn with_header(mut self, name: String, value: String) -> Self {
        self.extra_headers.push((name, value));
        self
    }

    /// Set the device GUID for the JSON envelope.
    pub fn with_guid(mut self, guid: impl Into<String>) -> Self {
        self.guid = guid.into();
        self
    }

    /// Request the content key for one track/key URI.
    ///
    /// * `adam_id` — the track's Adam ID.
    /// * `key_uri` — the key URI from the HLS playlist (the
    ///   `skd://…` URI); it is carried verbatim in the SPC's Asset
    ///   TLLV slab, matching the portable client engine.
    pub fn content_key(&self, adam_id: &str, key_uri: &str) -> Result<ContentKey, FpError> {
        let adam_id_u64: u64 = adam_id
            .parse()
            .map_err(|e| FpError::SpcGenerate(format!("invalid adam id {adam_id:?}: {e}")))?;
        let request = generator::SpcRequest {
            cert_der: self.cert_der.clone(),
            key_uri: key_uri.to_string(),
            adam_id: adam_id_u64,
            ..Default::default()
        };
        let (spc_result, session) =
            generator::generate_with_session(&request).map_err(FpError::SpcGenerate)?;
        let spc = spc_result.data;
        let spc_b64 = base64::engine::general_purpose::STANDARD.encode(&spc);

        let body = content_key_envelope(&self.guid, adam_id, &spc_b64, key_uri);

        let mut req = self.base_request();
        if let Some(signer) = &self.signer {
            let signature =
                signer(&body).map_err(|e| FpError::BadResponse(format!("SAP sign failed: {e}")))?;
            req = req.set("X-Apple-ActionSignature", &signature);
        }
        let resp = match req.send_bytes(&body) {
            Ok(r) => r,
            Err(e) => {
                // ureq surfaces non-2xx as Err(Status(..)) with the
                // Response attached — take ownership once and split
                // it into (status, body) for server diagnosis.
                let is_status = matches!(e, ureq::Error::Status(..));
                if is_status {
                    let r = e.into_response().expect("Status error carries a response");
                    let status = r.status();
                    let b = r.into_string().unwrap_or_default();
                    let b = truncate_server_body(b);
                    return Err(FpError::Server { status, body: b });
                }
                return Err(FpError::Http(Box::new(e)));
            }
        };

        let status = resp.status();
        if !(200..300).contains(&status) {
            let body = resp.into_string().unwrap_or_default();
            // Pass through verbatim (truncated) for live-fire debugging.
            let body = truncate_server_body(body);
            return Err(FpError::Server { status, body });
        }

        let text = resp
            .into_string()
            .map_err(|e| FpError::BadResponse(format!("body read failed: {e}")))?;

        // Response envelope is expected to be JSON with a "ckc" field
        // carrying the base64 CKC. Unknown shapes surface the raw body.
        write_debug_response("ok", &text)?;
        let json: serde_json::Value =
            serde_json::from_str(&text).map_err(|_| FpError::BadResponse(text.clone()))?;
        if let Some(reply_status) = json.get("status").and_then(|v| v.as_i64()) {
            if reply_status != 0 {
                let error_code = json.get("errorCode").cloned().unwrap_or_default();
                return Err(FpError::BadResponse(format!(
                    "server rejected SPC: status={reply_status} errorCode={error_code}"
                )));
            }
        }
        let ckc_b64 = match json.get("ckc").and_then(|v| v.as_str()) {
            Some(c) => c,
            None => {
                write_debug_response("shape", &text)?;
                return Err(FpError::BadResponse(format!(
                    "no `ckc` field; response keys: {:?}",
                    json.as_object().map(|o| o.keys().collect::<Vec<_>>())
                )));
            }
        };
        let ckc_bytes = base64::engine::general_purpose::STANDARD
            .decode(ckc_b64)
            .map_err(|e| FpError::BadResponse(format!("ckc not base64: {e}")))?;

        let ckc =
            kotone_ckc::parse_ckc(&ckc_bytes).map_err(|e| FpError::CkcParse(e.to_string()))?;
        // Unwrap chain per FPExtractor.FetchKey: the CKC stream key is
        // derived from the R1 we generated (echoed by the server) and
        // our AR seed; the content key is ECB-decrypted under our SK.
        let key = kotone_ckc::unwrap_ckc(&ckc, &session.r1, &session.anti_replay_seed, &session.sk)
            .map_err(|e| FpError::CkcContent(e.to_string()))?;
        let key_bytes: [u8; 16] = key.key.as_slice().try_into().map_err(|_| {
            FpError::CkcContent(format!(
                "content key must be 16 bytes, got {}",
                key.key.len()
            ))
        })?;
        let iv: [u8; 16] = key.iv.as_slice().try_into().map_err(|_| {
            FpError::CkcContent(format!("content IV must be 16 bytes, got {}", key.iv.len()))
        })?;
        Ok(ContentKey {
            bytes: key_bytes,
            iv,
        })
    }
    /// Post a pre-encoded JSON envelope (already-built SPC
    /// experiments: golden replay, slab-shape probes) through the
    /// same header/transport pipeline as [`Self::content_key`] and
    /// return the raw response body verbatim.
    pub fn post_raw_envelope(&self, body: &[u8]) -> String {
        let mut req = self.base_request();
        if let Some(signer) = &self.signer {
            match signer(body) {
                Ok(signature) => req = req.set("X-Apple-ActionSignature", &signature),
                Err(e) => return format!("SAP sign failed: {e}"),
            }
        }
        match req.send_bytes(body) {
            Ok(r) => r.into_string().unwrap_or_default(),
            Err(e) => match e {
                ureq::Error::Status(_, r) => r.into_string().unwrap_or_default(),
                other => format!("transport error: {other}"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FPS_CERT_B64;

    #[test]
    fn client_builds_without_ask() {
        let client = FpsClient::new(FPS_CERT_B64).unwrap();
        assert!(!client.cert_der.is_empty());
    }

    #[test]
    fn bad_cert_rejected_at_construction() {
        assert!(FpsClient::new("!!!").is_err());
    }

    #[test]
    fn online_content_key_envelope_omits_offline() {
        let body = content_key_envelope("device-guid", "42", "c3Bj", "skd://key");
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(value.get("offline").is_none());
        assert_eq!(
            value,
            serde_json::json!({
                "guid": "device-guid",
                "adamId": "42",
                "spc": "c3Bj",
                "keyUri": "skd://key",
            })
        );
    }

    #[test]
    fn server_body_truncation_preserves_utf8_boundaries() {
        let ascii = "a".repeat(SERVER_BODY_LIMIT - 1);
        let truncated = truncate_server_body(format!("{ascii}€tail"));
        assert_eq!(truncated, format!("{ascii}…"));

        let exact = format!("{}€", "a".repeat(SERVER_BODY_LIMIT - 3));
        assert_eq!(exact.len(), SERVER_BODY_LIMIT);
        assert_eq!(truncate_server_body(exact.clone()), exact);
    }

    fn test_debug_dir(name: &str) -> PathBuf {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "am-fp-fpsac-{name}-{}-{timestamp}",
            std::process::id()
        ))
    }

    #[test]
    fn debug_response_requires_explicit_opt_in_even_with_dir() {
        let dir = test_debug_dir("disabled");
        std::fs::create_dir(&dir).unwrap();
        write_debug_response_with_env(
            "ok",
            "sensitive response",
            None,
            Some(dir.as_os_str().to_owned()),
        )
        .unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn enabled_debug_responses_use_unique_files() {
        let dir = test_debug_dir("enabled");
        std::fs::create_dir(&dir).unwrap();
        for body in ["first", "second"] {
            write_debug_response_with_env(
                "ok",
                body,
                Some(OsString::from("1")),
                Some(dir.as_os_str().to_owned()),
            )
            .unwrap();
        }
        let paths = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(paths.len(), 2);
        assert_ne!(paths[0].file_name(), paths[1].file_name());
        let mut bodies = paths
            .iter()
            .map(|path| std::fs::read_to_string(path).unwrap())
            .collect::<Vec<_>>();
        bodies.sort();
        assert_eq!(bodies, ["first", "second"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn enabled_debug_response_returns_write_errors() {
        let file = test_debug_dir("not-a-directory");
        std::fs::write(&file, "file").unwrap();
        let error = write_debug_response_with_env(
            "ok",
            "body",
            Some(OsString::from("1")),
            Some(file.as_os_str().to_owned()),
        )
        .unwrap_err();
        assert!(matches!(error, FpError::BadResponse(_)));
        assert!(error
            .to_string()
            .contains("failed to write FairPlay debug response"));
        std::fs::remove_file(&file).unwrap();
    }
}
