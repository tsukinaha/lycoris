//! SAP store-action signatures: one lazily set-up session per process.
//!
//! Mirrors apple-auth's `StoreClient::prepare_sap` (MIT): the Android URL
//! bag's `sign-sap-setup-cert` endpoint yields the binary certificate, the
//! `sign-sap-setup` endpoint exchanges the setup request for the reply
//! buffer, and every store action then carries
//! `X-Apple-ActionSignature: Base64(sign(exact body))`.
//!
//! The signature is required by the store edge for `authenticate` and the
//! `createMusicToken` mint; it is independent of the ADI/AMD identity.

use std::sync::{Mutex, OnceLock};

use base64::Engine as _;

use crate::bag::{store_bag, STORE_AGENT, STORE_LANGUAGE};
use crate::sap::{SapEntropy, SapPlatform, SapSession};

const CERT_KEY: &str = "sign-sap-setup-cert";
const SETUP_BUFFER: &str = "sign-sap-setup-buffer";

static SESSION: OnceLock<Mutex<Option<SapSession>>> = OnceLock::new();

fn slot() -> &'static Mutex<Option<SapSession>> {
    SESSION.get_or_init(|| Mutex::new(None))
}

/// `X-Apple-ActionSignature` value for one outgoing store body.
///
/// `body` must be the exact bytes sent on the wire; bodyless GET/HEAD
/// requests sign an empty slice.
pub fn sign(body: &[u8]) -> Result<String, String> {
    let mut guard = slot()
        .lock()
        .map_err(|_| "SAP session lock poisoned".to_string())?;
    if !guard.as_ref().is_some_and(SapSession::ready) {
        *guard = Some(setup().map_err(|e| format!("SAP setup: {e}"))?);
    }
    let session = guard.as_ref().expect("SAP session was just set up");
    Ok(base64::engine::general_purpose::STANDARD.encode(session.sign(body)))
}

fn setup() -> Result<SapSession, String> {
    let agent = crate::https::apple_agent();
    let bag = store_bag()?;
    let cert_url = bag
        .sap_cert
        .as_deref()
        .ok_or("store URL bag has no sign-sap-setup-cert")?;
    let setup_url = bag
        .sap_setup
        .as_deref()
        .ok_or("store URL bag has no sign-sap-setup")?;
    // The SAP handshake is an Android store action; the certificate and
    // setup endpoints are gated on the Android Music UA (the generic UA
    // bag serves the retired legacy setup endpoint).
    let certificate = {
        let cert = agent
            .get(cert_url)
            .set("User-Agent", STORE_AGENT)
            .set("Accept-Language", STORE_LANGUAGE)
            .call()
            .map_err(http_error)?;
        let raw = cert.into_string().map_err(|e| e.to_string())?;
        let value: plist::Value =
            plist::from_bytes(raw.as_bytes()).map_err(|e| format!("SAP certificate plist: {e}"))?;
        let data = value
            .as_dictionary()
            .and_then(|d| d.get(CERT_KEY))
            .and_then(plist::Value::as_data)
            .ok_or("SAP certificate plist has no data")?;
        data.to_vec()
    };
    let mut session = SapSession::new(&certificate, SapPlatform::Android, &SapEntropy::random());
    let mut payload = plist::Dictionary::new();
    payload.insert(
        SETUP_BUFFER.into(),
        plist::Value::Data(session.request().to_vec()),
    );
    let mut body = Vec::new();
    plist::to_writer_xml(&mut body, &plist::Value::Dictionary(payload))
        .map_err(|e| format!("SAP setup plist: {e}"))?;
    let response = agent
        .post(setup_url)
        .set("User-Agent", STORE_AGENT)
        .set("Accept-Language", STORE_LANGUAGE)
        .set("Content-Type", "application/x-apple-plist")
        .send_bytes(&body)
        .map_err(http_error)?;
    let raw = response.into_string().map_err(|e| e.to_string())?;
    let value: plist::Value =
        plist::from_bytes(raw.as_bytes()).map_err(|e| format!("SAP setup reply plist: {e}"))?;
    let reply = value
        .as_dictionary()
        .and_then(|d| d.get(SETUP_BUFFER))
        .and_then(plist::Value::as_data)
        .ok_or("SAP setup reply has no sign-sap-setup-buffer")?;
    session.finish(reply);
    Ok(session)
}

fn http_error(error: ureq::Error) -> String {
    match error {
        ureq::Error::Status(code, _) => format!("HTTP {code}"),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    /// Live probe (`--ignored`): the full URL-bag → certificate → setup →
    /// sign path. This is the only coverage of the transport half the
    /// offline SAP tests do not exercise.
    #[test]
    #[ignore = "network: URL bag + SAP setup"]
    fn live_setup_and_sign() {
        use base64::Engine as _;
        let signature = super::sign(b"amdc-sap-probe").expect("SAP sign");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(signature)
            .expect("base64 signature");
        assert_eq!(raw[0], 2, "signature version");
        assert!(
            raw.len() == 37 + 448 || raw.len() == 37 + 464,
            "signature length {}",
            raw.len()
        );
        eprintln!("SAP signature: {} bytes", raw.len());
    }
}
