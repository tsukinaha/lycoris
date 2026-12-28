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

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;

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

/// Parse a proxy URL from standard environment variables, supporting `http://`,
/// `socks5://`, `socks5h://` (normalized to `socks5://`), `socks4://`, and `socks4a://`.
pub fn env_proxy() -> Option<ureq::Proxy> {
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        let Ok(raw) = std::env::var(key) else {
            continue;
        };
        if let Some(proxy) = parse_proxy_url(&raw) {
            return Some(proxy);
        }
    }
    None
}

fn parse_proxy_url(raw: &str) -> Option<ureq::Proxy> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if let Some(rest) = trimmed.strip_prefix("socks5h://") {
        format!("socks5://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("SOCKS5H://") {
        format!("socks5://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("http://{rest}")
    } else {
        trimmed.to_owned()
    };
    ureq::Proxy::new(normalized).ok()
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
    let mut builder = ureq::AgentBuilder::new()
        .tls_config(CONFIG.clone())
        .resolver(ResilientResolver)
        .redirects(redirects)
        .max_idle_connections(0)
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(30))
        .timeout_write(Duration::from_secs(15));
    if let Some(proxy) = env_proxy() {
        builder = builder.proxy(proxy);
    }
    // ureq's `cookies` feature gives the agent an in-memory jar by
    // default. It matters here: the GrandSlam login sets `.apple.com`
    // account cookies, and the store endpoints (apiToken,
    // createMusicToken) authenticate the session with them. Without
    // the jar every request starts unauthenticated.
    builder.build()
}

/// Resilient DNS resolver for `ureq`: uses system `ToSocketAddrs` first, and if
/// glibc NSS / `getaddrinfo` returns `Name or service not known` (e.g. Tailscale
/// MagicDNS / `systemd-resolved` / CNAME-only-IPv4 quirks or stale `resolv.conf`),
/// falls back directly to pure-Rust UDP DNS `A` queries against `/etc/resolv.conf`
/// nameservers and public DNS fallbacks.
#[derive(Clone, Copy, Debug, Default)]
pub struct ResilientResolver;

impl ureq::Resolver for ResilientResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        match netloc.to_socket_addrs() {
            Ok(addrs) => {
                let list: Vec<SocketAddr> = addrs.collect();
                if !list.is_empty() {
                    return Ok(list);
                }
            }
            Err(primary_err) => {
                if let Ok(fallback) = resolve_via_udp_dns(netloc) {
                    if !fallback.is_empty() {
                        return Ok(fallback);
                    }
                }
                return Err(primary_err);
            }
        }
        resolve_via_udp_dns(netloc)
    }
}

fn split_netloc(netloc: &str) -> Option<(&str, u16)> {
    if let Some(rest) = netloc.strip_prefix('[') {
        let (host, port_str) = rest.split_once("]:")?;
        return Some((host, port_str.parse().ok()?));
    }
    let (host, port_str) = netloc.rsplit_once(':')?;
    Some((host, port_str.parse().ok()?))
}

fn parse_resolv_conf_nameservers(content: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = line.strip_prefix("nameserver") else {
            continue;
        };
        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        // Strip IPv6 zone identifier if present (e.g. fe80::1%eth0)
        let clean = token.split('%').next().unwrap_or(token);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

fn candidate_nameservers() -> Vec<IpAddr> {
    let mut servers = std::fs::read_to_string("/etc/resolv.conf")
        .map(|raw| parse_resolv_conf_nameservers(&raw))
        .unwrap_or_default();
    for fallback in [
        IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    ] {
        if !servers.contains(&fallback) {
            servers.push(fallback);
        }
    }
    servers
}

fn build_dns_a_query(txid: u16, host: &str) -> Option<Vec<u8>> {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(buf)
}

fn read_dns_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut next_offset = offset;
    let mut steps = 0usize;
    loop {
        if offset >= packet.len() || steps > 64 {
            return None;
        }
        steps += 1;
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                next_offset = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            if !jumped {
                next_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
            continue;
        }
        let label_len = len as usize;
        let start = offset + 1;
        let end = start + label_len;
        if end > packet.len() {
            return None;
        }
        labels.push(std::str::from_utf8(&packet[start..end]).ok()?.to_owned());
        offset = end;
        if !jumped {
            next_offset = end;
        }
    }
    Some((labels.join("."), next_offset))
}

fn parse_dns_a_response(packet: &[u8], expected_txid: u16) -> Option<(Vec<Ipv4Addr>, Option<String>)> {
    if packet.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if txid != expected_txid || (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, after) = read_dns_name(packet, offset)?;
        offset = after + 4;
        if offset > packet.len() {
            return None;
        }
    }
    let mut addrs = Vec::new();
    let mut cname = None;
    for _ in 0..ancount {
        let (_, after_name) = read_dns_name(packet, offset)?;
        if after_name + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[after_name], packet[after_name + 1]]);
        let rclass = u16::from_be_bytes([packet[after_name + 2], packet[after_name + 3]]);
        let rdlen = u16::from_be_bytes([packet[after_name + 8], packet[after_name + 9]]) as usize;
        let rdata = after_name + 10;
        let next = rdata + rdlen;
        if next > packet.len() {
            return None;
        }
        if rclass == 1 {
            if rtype == 1 && rdlen == 4 {
                addrs.push(Ipv4Addr::new(
                    packet[rdata],
                    packet[rdata + 1],
                    packet[rdata + 2],
                    packet[rdata + 3],
                ));
            } else if rtype == 5 && cname.is_none() {
                if let Some((target, _)) = read_dns_name(packet, rdata) {
                    if !target.is_empty() {
                        cname = Some(target);
                    }
                }
            }
        }
        offset = next;
    }
    Some((addrs, cname))
}

fn query_udp_dns_a(server: IpAddr, host: &str) -> Option<(Vec<Ipv4Addr>, Option<String>)> {
    let bind_addr = match server {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = UdpSocket::bind(bind_addr).ok()?;
    let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = socket.set_write_timeout(Some(Duration::from_secs(2)));
    let txid: u16 = rand::random();
    let query = build_dns_a_query(txid, host)?;
    socket.send_to(&query, SocketAddr::new(server, 53)).ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = socket.recv_from(&mut buf).ok()?;
    parse_dns_a_response(&buf[..n], txid)
}

pub(crate) fn resolve_via_udp_dns(netloc: &str) -> io::Result<Vec<SocketAddr>> {
    let (host, port) = split_netloc(netloc).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid netloc: {netloc}"),
        )
    })?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    for server in candidate_nameservers() {
        let mut current = host.to_owned();
        for _ in 0..4 {
            let Some((ips, cname)) = query_udp_dns_a(server, &current) else {
                break;
            };
            if !ips.is_empty() {
                return Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(IpAddr::V4(ip), port))
                    .collect());
            }
            if let Some(next_host) = cname {
                current = next_host;
            } else {
                break;
            }
        }
    }
    Err(io::Error::other(format!(
        "UDP DNS fallback failed to resolve {host}"
    )))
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

    #[test]
    fn parse_proxy_url_accepts_http_socks5_and_socks5h() {
        assert!(parse_proxy_url("http://127.0.0.1:7890").is_some());
        assert!(parse_proxy_url("socks5://127.0.0.1:7890").is_some());
        assert!(parse_proxy_url("socks5h://127.0.0.1:7890").is_some());
        assert!(parse_proxy_url("   ").is_none());
    }

    #[test]
    fn parse_resolv_conf_extracts_tailscale_and_ipv6_nameservers() {
        let conf = "\
# generated by tailscale
nameserver 100.100.100.100
nameserver fd7a:115c:a1e0::53
nameserver fe80::1%eth0
search tailacb126.ts.net
";
        let ns = parse_resolv_conf_nameservers(conf);
        assert_eq!(
            ns,
            vec![
                IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
                IpAddr::V6("fd7a:115c:a1e0::53".parse().unwrap()),
                IpAddr::V6("fe80::1".parse().unwrap()),
            ]
        );
    }

    #[test]
    fn parse_dns_a_response_handles_cname_and_compression() {
        // Synthetic DNS response: gsa.apple.com -> CNAME target.akadns.net -> A 17.32.194.2
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0xABCDu16.to_be_bytes()); // txid
        pkt.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        // Question at offset 12: gsa.apple.com
        pkt.extend_from_slice(&[3, b'g', b's', b'a', 5, b'a', b'p', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        // Answer 1: pointer to offset 12, CNAME -> "x.akadns.net"
        pkt.extend_from_slice(&[0xC0, 12]);
        pkt.extend_from_slice(&5u16.to_be_bytes()); // CNAME
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&60u32.to_be_bytes());
        let cname_rdata = [1, b'x', 6, b'a', b'k', b'a', b'd', b'n', b's', 3, b'n', b'e', b't', 0];
        pkt.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
        let cname_offset = pkt.len();
        pkt.extend_from_slice(&cname_rdata);
        // Answer 2: pointer to cname_offset, A -> 17.32.194.2
        pkt.extend_from_slice(&[0xC0, cname_offset as u8]);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[17, 32, 194, 2]);

        let (ips, cname) = parse_dns_a_response(&pkt, 0xABCD).expect("valid response");
        assert_eq!(ips, vec![Ipv4Addr::new(17, 32, 194, 2)]);
        assert_eq!(cname.as_deref(), Some("x.akadns.net"));
    }

    #[test]
    #[ignore = "network: queries UDP DNS for gsa.apple.com"]
    fn resolve_via_udp_dns_resolves_gsa_apple_com() {
        let addrs = resolve_via_udp_dns("gsa.apple.com:443").expect("udp dns resolve");
        eprintln!("udp dns gsa.apple.com:443 -> {addrs:?}");
        assert!(!addrs.is_empty());
    }
}
