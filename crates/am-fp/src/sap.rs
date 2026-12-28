//! FairPlay SAP (Server-Aware Protocol) setup messages.
//!
//! Captured live during fresh-ADI provisioning (interme/sap_cap/,
//! STATUS.md §121-123): the wrapper performs a two-step handshake
//! against `s.mzstatic.com/sap/setupCert.plist` and
//! `fpinit.itunes.apple.com/v1/signSapSetup/legacy` before any
//! fpsac key request works.
//!
//! Wire format of `sign-sap-setup-cert` (2385 B):
//! ```text
//! [02] [4B BE len = 1046] [DER: Apple System Integration CA]
//!     [4B BE len = 1329] [DER: DRM Technologies A01 leaf]
//! ```
//!
//! Wire format of `sign-sap-setup-buffer` (1428 B, session-random):
//! ```text
//! [21B header: 02 | 16B session nonce | 4B BE body len = 0x4E0]
//! [1248B body — ADI-whitebox-derived session material]
//! [21B nonce]
//! [4B BE len = 0x86] [134B trailing record]
//! ```
//! Every byte outside the constant length fields differs between
//! provisioning sessions (verified across two live captures);
//! the body is not replayable — the server answers `<Error>`
//! for a reused buffer. A Rust client must *construct* it from
//! the ADI session state (same white-box op family as §85-86).

/// Minimum bytes of the fixed envelope every buffer must carry.
pub const SAP_BUFFER_LEN: usize = 1428;
/// Length of the encrypted body inside the buffer.
pub const SAP_BODY_LEN: usize = 1248;
/// Length of the trailing record (its own 4-byte length field excluded).
pub const SAP_TRAILER_LEN: usize = 134;
/// First byte of the setup-cert chain (observed live).
pub const SAP_CERT_VERSION_TAG: u8 = 0x01;
/// First byte of the setup-buffer envelope (observed live).
pub const SAP_BUFFER_VERSION_TAG: u8 = 0x02;

/// A parsed `sign-sap-setup-cert` chain.
#[derive(Debug, Clone)]
pub struct SapCertChain {
    /// Apple System Integration Certification Authority (DER).
    pub integration_ca: Vec<u8>,
    /// DRM Technologies A01 leaf certificate (DER).
    pub drm_leaf: Vec<u8>,
}

impl SapCertChain {
    /// Parse the 2385-byte `sign-sap-setup-cert` value.
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader { data, pos: 0 };
        if r.peek_u8() != Some(SAP_CERT_VERSION_TAG) {
            return Err("setup-cert: bad version tag");
        }
        r.skip(2); // 01 02: version pair observed in both captures
        let ca_len = r.be32()? as usize;
        let integration_ca = r.take(ca_len)?.to_vec();
        let leaf_len = r.be32()? as usize;
        let drm_leaf = r.take(leaf_len)?.to_vec();
        if r.remaining() != 0 {
            return Err("setup-cert: trailing bytes");
        }
        Ok(Self { integration_ca, drm_leaf })
    }

    /// Serialize back to the wire format.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.integration_ca.len() + self.drm_leaf.len());
        out.push(SAP_CERT_VERSION_TAG);
        out.push(0x02);
        out.extend_from_slice(&(self.integration_ca.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.integration_ca);
        out.extend_from_slice(&(self.drm_leaf.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.drm_leaf);
        out
    }
}

/// A parsed `sign-sap-setup-buffer` envelope (fields stay opaque
/// until the white-box body generator lands).
#[derive(Debug, Clone)]
pub struct SapSetupBuffer {
    /// 16 session-nonce bytes after the version tag.
    pub header_nonce: [u8; 16],
    /// 1248-byte white-box-derived body.
    pub body: Vec<u8>,
    /// 21-byte second nonce between body and trailer.
    pub mid_nonce: [u8; 21],
    /// 134-byte trailing record.
    pub trailer: Vec<u8>,
}

impl SapSetupBuffer {
    /// Parse the 1428-byte `sign-sap-setup-buffer` value.
    pub fn parse(data: &[u8]) -> Result<Self, &'static str> {
        let mut r = Reader { data, pos: 0 };
        if r.peek_u8() != Some(SAP_BUFFER_VERSION_TAG) {
            return Err("setup-buffer: bad version tag");
        }
        r.skip(1);
        let header_nonce: [u8; 16] = r
            .take(16)?
            .try_into()
            .map_err(|_| "setup-buffer: nonce")?;
        let body_len = r.be32()? as usize;
        if body_len != SAP_BODY_LEN {
            return Err("setup-buffer: unexpected body length");
        }
        let body = r.take(SAP_BODY_LEN)?.to_vec();
        let mid_nonce: [u8; 21] = r
            .take(21)?
            .try_into()
            .map_err(|_| "setup-buffer: mid nonce")?;
        let trailer_len = r.be32()? as usize;
        if trailer_len != SAP_TRAILER_LEN {
            return Err("setup-buffer: unexpected trailer length");
        }
        let trailer = r.take(SAP_TRAILER_LEN)?.to_vec();
        if r.remaining() != 0 {
            return Err("setup-buffer: trailing bytes");
        }
        Ok(Self { header_nonce, body, mid_nonce, trailer })
    }

    /// Serialize back to the wire format.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SAP_BUFFER_LEN);
        out.push(SAP_BUFFER_VERSION_TAG);
        out.extend_from_slice(&self.header_nonce);
        out.extend_from_slice(&(SAP_BODY_LEN as u32).to_be_bytes());
        out.extend_from_slice(&self.body);
        out.extend_from_slice(&self.mid_nonce);
        out.extend_from_slice(&(self.trailer.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.trailer);
        out
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn peek_u8(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }
    fn skip(&mut self, n: usize) {
        self.pos += n;
    }
    fn be32(&mut self) -> Result<u32, &'static str> {
        let b = self
            .take(4)
            .map_err(|_| "read: length field out of bounds")?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.pos + n;
        if end > self.data.len() {
            return Err("read: out of bounds");
        }
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
}


/// Transport-level SAP handshake client (T-RUST-3).
///
/// Wire contract (captured live, §126, interme/sap_cap/mitm_login60):
/// * `GET  https://s.mzstatic.com/sap/setupCert.plist` with the
///   `X-Token` / `X-Dsid` / `X-Apple-Store-Front` / UA headers —
///   returns a gzip plist echoing the `sign-sap-setup-cert` chain.
/// * `POST https://fpinit.itunes.apple.com/v1/signSapSetup/legacy`
///   with an XML plist body `{sign-sap-setup-buffer: <1428B>}` and
///   the same headers — returns the server's symmetric envelope.
///
/// The 1248-byte envelope bodies are ADI-whitebox-derived (§123)
/// and supplied by a [`SapBodySource`]; the closed-form generator
/// plugs in there once the op fit lands.
pub struct SapClient {
    agent: ureq::Agent,
    setup_cert_url: String,
    setup_url: String,
    /// FairPlay token header (X-Token).
    pub token: String,
    /// Directory Services ID header (X-Dsid).
    pub dsid: String,
    /// Storefront header value.
    pub storefront: String,
    /// Android Music user agent.
    pub user_agent: String,
}

/// Errors for the SAP handshake.
#[derive(Debug)]
pub enum SapError {
    /// Transport failure.
    Http(String),
    /// Non-200 response (server usually says `<Error>`).
    Status(u16, String),
    /// Response did not match the envelope contract.
    Envelope(&'static str),
    /// The plist XML was malformed.
    Plist(String),
}

impl SapClient {
    /// Client for the production endpoints.
    pub fn production(token: &str, dsid: &str, storefront: &str) -> Self {
        let mut builder = ureq::AgentBuilder::new()
            .resolver(am_auth::https::ResilientResolver)
            .timeout_connect(std::time::Duration::from_secs(15))
            .timeout_read(std::time::Duration::from_secs(30))
            .user_agent("am-fp/0.1");
        if let Some(proxy) = am_auth::https::env_proxy() {
            builder = builder.proxy(proxy);
        }
        Self {
            agent: builder.build(),
            setup_cert_url: "https://s.mzstatic.com/sap/setupCert.plist".into(),
            setup_url: "https://fpinit.itunes.apple.com/v1/signSapSetup/legacy".into(),
            token: token.into(),
            dsid: dsid.into(),
            storefront: storefront.into(),
            user_agent: "Music/5.0.2 Android/10 model/Pixel 8 build/7663313 (dt:66)".into(),
        }
    }

    fn sign_request(&self, req: ureq::Request) -> ureq::Request {
        req.set("User-Agent", &self.user_agent)
            .set("X-Apple-Store-Front", &self.storefront)
            .set("X-Dsid", &self.dsid)
            .set("X-Token", &self.token)
            .set("Accept-Language", "en-US")
            .set("Accept", "*/*")
    }

    /// Step 1: fetch the setup-cert chain (server echoes the
    /// certificate pair).
    pub fn fetch_setup_cert(&self) -> Result<Vec<u8>, SapError> {
        let resp = self
            .sign_request(self.agent.get(&self.setup_cert_url))
            .call()
            .map_err(|e| SapError::Http(e.to_string()))?;
        if resp.status() != 200 {
            return Err(SapError::Status(resp.status(), resp.into_string().unwrap_or_default()));
        }
        let mut raw = Vec::new();
        resp.into_reader()
            .read_to_end(&mut raw)
            .map_err(|e| SapError::Http(e.to_string()))?;
        // The endpoint serves gzip.
        if raw.first() == Some(&0x1f) {
            raw = crate::sap::gunzip(&raw).map_err(SapError::Plist)?;
        }
        let body = String::from_utf8_lossy(&raw).to_string();
        let b64 = extract_plist_data(&body, "sign-sap-setup-cert")
            .ok_or(SapError::Plist("no sign-sap-setup-cert in response".into()))?;
        let chain = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| SapError::Plist(e.to_string()))?
        };
        // Validate the chain envelope before returning.
        SapCertChain::parse(&chain).map_err(SapError::Envelope)?;
        Ok(chain)
    }

    /// Step 2: exchange the setup buffer for the server's
    /// envelope. `buffer` is the 1428-byte request envelope;
    /// the reply's identical-shape envelope is returned.
    pub fn exchange_setup_buffer(&self, buffer: &[u8]) -> Result<Vec<u8>, SapError> {
        SapSetupBuffer::parse(buffer).map_err(SapError::Envelope)?;
        let b64 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(buffer)
        };
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>sign-sap-setup-buffer</key>\n\t<data>\n{}\n\t</data>\n</dict>\n</plist>\n",
            wrap76(&b64)
        );
        let resp = self
            .sign_request(self.agent.post(&self.setup_url))
            .set("Content-Type", "application/x-www-form-urlencoded")
            .send_bytes(body.as_bytes())
            .map_err(|e| SapError::Http(e.to_string()))?;
        if resp.status() != 200 {
            return Err(SapError::Status(resp.status(), resp.into_string().unwrap_or_default()));
        }
        let text = resp
            .into_string()
            .map_err(|e| SapError::Http(e.to_string()))?;
        let b64 = extract_plist_data(&text, "sign-sap-setup-buffer")
            .ok_or(SapError::Plist("no sign-sap-setup-buffer in response".into()))?;
        let env = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| SapError::Plist(e.to_string()))?
        };
        SapSetupBuffer::parse(&env).map_err(SapError::Envelope)?;
        Ok(env)
    }
}

/// Pull the `<data>` payload for `key` out of a flat plist string
/// (the SAP endpoints emit one-key dictionaries; a full plist
/// parser is overkill on this path and keeps the crate lean).
pub fn extract_plist_data(body: &str, key: &str) -> Option<String> {
    let tag = format!("<key>{key}</key>");
    let i = body.find(&tag)?;
    let rest = &body[i + tag.len()..];
    let j = rest.find("<data>")?;
    let k = rest.find("</data>")?;
    if k <= j { return None; }
    Some(rest[j + 6..k].to_string())
}

fn wrap76(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / 76);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && i % 76 == 0 {
            out.push('\n');
        }
        out.push(c);
    }
    out
}

/// Minimal gzip decompressor (RFC 1952, deflate via
/// `flate2::read::GzDecoder` — the workspace already ships flate2
/// for the FP gzip slab paths).
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    use flate2::read::GzDecoder;
    use std::io::Read;
    let mut out = Vec::new();
    let mut d = GzDecoder::new(data);
    d.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn golden_path(name: &str) -> std::path::PathBuf {
        // Tests run with CWD = crate root.
        std::path::PathBuf::from("tests/sap_golden").join(name)
    }

    /// Live capture (fresh-ADI login, interme/sap_cap §121):
    /// the setup-cert chain must round-trip byte-for-byte.
    #[test]
    fn setup_cert_golden_roundtrip() {
        let raw = std::fs::read(golden_path("setup_cert.bin")).expect("golden cert fixture");
        assert_eq!(raw.len(), 2385);
        let chain = SapCertChain::parse(&raw).expect("parse golden cert chain");
        assert_eq!(chain.integration_ca.len(), 1046);
        assert_eq!(chain.drm_leaf.len(), 1329);
        assert!(chain.integration_ca.starts_with(&[0x30, 0x82]));
        assert!(chain.drm_leaf.starts_with(&[0x30, 0x82]));
        assert_eq!(chain.serialize(), raw);
    }

    /// Live capture (§123): the buffer envelope from a second
    /// provisioning session must parse with the fixed layout and
    /// round-trip.
    #[test]
    fn setup_buffer_golden_envelope() {
        let raw = std::fs::read(golden_path("setup_buffer.bin")).expect("golden buffer fixture");
        assert_eq!(raw.len(), SAP_BUFFER_LEN);
        let buf = SapSetupBuffer::parse(&raw).expect("parse golden buffer");
        assert_eq!(buf.body.len(), SAP_BODY_LEN);
        assert_eq!(buf.trailer.len(), SAP_TRAILER_LEN);
        assert_eq!(buf.serialize(), raw);

        // Both live captures (different sessions) share only the
        // structural bytes: byte 0 and the two length fields.
        assert_eq!(raw[0], SAP_BUFFER_VERSION_TAG);
        assert_eq!(&raw[17..21], &(SAP_BODY_LEN as u32).to_be_bytes());
        let trailer_len_at = 21 + SAP_BODY_LEN + 21;
        assert_eq!(
            &raw[trailer_len_at..trailer_len_at + 4],
            &(SAP_TRAILER_LEN as u32).to_be_bytes()
        );

        // Structural corruption must be rejected.
        let mut bad = raw.clone();
        bad[17] = 0xFF; // body length field (offset 17..21)
        assert!(SapSetupBuffer::parse(&bad).is_err());
        assert!(SapSetupBuffer::parse(&raw[..100]).is_err());
    }

    /// Live capture of the *server's* signSapSetup answer (MITM,
    /// §126): the response uses the same 1428-byte envelope, so
    /// the handshake is a symmetric exchange of wrapped session
    /// material.
    #[test]
    fn setup_response_golden_envelope() {
        let raw = std::fs::read(golden_path("setup_response.bin"))
            .expect("golden response fixture");
        assert_eq!(raw.len(), SAP_BUFFER_LEN);
        assert_eq!(raw[0], SAP_BUFFER_VERSION_TAG);
        assert_eq!(&raw[17..21], &(SAP_BODY_LEN as u32).to_be_bytes());
        let buf = SapSetupBuffer::parse(&raw).expect("parse golden response");
        assert_eq!(buf.serialize(), raw);
        // The two envelopes (request vs response) must differ in
        // every non-structural byte — they carry the two halves
        // of the session key material.
        let req = std::fs::read(golden_path("setup_buffer.bin")).unwrap();
        assert_ne!(req[21..21 + SAP_BODY_LEN], raw[21..21 + SAP_BODY_LEN]);
    }
}