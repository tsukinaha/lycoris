//! HTTPS agent with Apple's private GrandSlam root added to the trust
//! store.
//!
//! `gsa.apple.com` chains to Apple's own "Apple Root CA" (a root that is
//! not in webpki's public bundle); every public GSA client (pypush
//! `verify=False`, SideStore icloud-auth `add_root_certificate(APPLE_ROOT)`)
//! adds this root. We do the same explicitly instead of disabling
//! verification: webpki roots + [`APPLE_ROOT`] appended, TLS checks intact.
//!
//! The root is the public "Apple Root CA" self-signed certificate (O=Apple
//! Inc., CN=Apple Root CA, valid 2006–2035) as carried by
//! SideStore/apple-private-apis (MPL-2.0) `icloud-auth/src/apple_root.der`.

use rustls::RootCertStore;
use std::sync::Arc;

/// Apple Root CA, DER (public self-signed root certificate, used by `gsa.apple.com`).
pub const APPLE_ROOT_DER: &[u8] = include_bytes!("apple_root.der");

/// Apple Root CA - G3, DER (public self-signed ECDSA root certificate, used by
/// `gsd.apple.com` via `Apple Server Authentication CA 2` during Store/AMD ADI
/// provisioning).
pub const APPLE_ROOT_G3_DER: &[u8] = include_bytes!("apple_root_g3.der");

/// Build an agent trusting the public webpki roots plus Apple's root.
pub fn apple_agent() -> ureq::Agent {
    static AGENT: std::sync::LazyLock<ureq::Agent> = std::sync::LazyLock::new(|| build(5));
    AGENT.clone()
}

/// Agent with automatic redirects disabled, for flows that must re-POST a
/// 302/307 themselves (ureq rewrites a 302 POST into a GET).
pub(crate) fn apple_agent_no_redirect() -> ureq::Agent {
    build(0)
}

/// System CA bundle candidates, in order. The single-bundle layout
/// covers Arch/Debian/Ubuntu (`/etc/ssl/certs/ca-certificates.crt`)
/// and Fedora/RHEL (`.pem`); the directory form covers
/// Fedora/NixOS/distributions that split roots. First readable entry
/// wins; an empty set leaves only the embedded Apple root (Apple
/// endpoints still verify through it).
pub fn system_ca_bundle() -> Option<std::path::PathBuf> {
    const CANDIDATES: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
    ];
    for c in CANDIDATES {
        if std::path::Path::new(c).is_file() {
            return Some(std::path::PathBuf::from(c));
        }
    }
    None
}

fn build(redirects: u32) -> ureq::Agent {
    static CONFIG: std::sync::LazyLock<Arc<rustls::ClientConfig>> =
        std::sync::LazyLock::new(|| {
            // Bundled Mozilla roots first: Windows, macOS and containers have no
            // bundle at the paths below, and anisette servers chain to public CAs.
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let system: Vec<_> = system_ca_bundle()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|s| {
                    rustls_pki_types::pem::PemObject::pem_slice_iter(s.as_bytes())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let system: Vec<_> = system.into_iter().filter_map(|r| r.ok()).collect();
            let _ = roots.add_parsable_certificates(system);
            let _ = roots.add(rustls_pki_types::CertificateDer::from(
                APPLE_ROOT_DER.to_vec(),
            ));
            let _ = roots.add(rustls_pki_types::CertificateDer::from(
                APPLE_ROOT_G3_DER.to_vec(),
            ));
            Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        });
    ureq::AgentBuilder::new()
        .tls_config(CONFIG.clone())
        .redirects(redirects)
        .max_idle_connections(0)
        .timeout_connect(std::time::Duration::from_secs(15))
        .timeout_read(std::time::Duration::from_secs(30))
        .timeout_write(std::time::Duration::from_secs(15))
        // ureq's `cookies` feature gives the agent an in-memory jar by
        // default. It matters here: the GrandSlam login sets `.apple.com`
        // account cookies, and the store endpoints (apiToken,
        // createMusicToken) authenticate the session with them. Without
        // the jar every request starts unauthenticated.
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_apple_roots_are_valid_trust_anchors() {
        let mut roots = RootCertStore::empty();
        roots
            .add(rustls_pki_types::CertificateDer::from(
                APPLE_ROOT_DER.to_vec(),
            ))
            .expect("Apple Root CA DER");
        roots
            .add(rustls_pki_types::CertificateDer::from(
                APPLE_ROOT_G3_DER.to_vec(),
            ))
            .expect("Apple Root CA - G3 DER");
        assert_eq!(roots.len(), 2);
    }
}
