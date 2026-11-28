//! Client IP resolution behind (and without) reverse proxies.
//!
//! Forwarded headers are attacker-controlled unless the TCP peer that sent
//! them is a proxy we trust. The panel therefore only honors them when the
//! socket peer is a trusted proxy:
//!
//! * loopback, RFC 1918 / CGNAT-free private IPv4, IPv6 unique-local and
//!   link-local peers (same-host Caddy/Nginx or a Compose network), or
//! * an address / CIDR listed in `RELAYPANEL_TRUSTED_PROXIES`
//!   (comma-separated, e.g. `203.0.113.10,198.51.100.0/24`).
//!
//! Which header carries the original client is chosen with
//! `RELAYPANEL_REAL_IP_HEADER`:
//!
//! * `x-forwarded-for` (default): the right-most hop that is not itself a
//!   trusted proxy. Proxies append the address they saw, so left-most entries
//!   are client-supplied and must not be trusted.
//! * `x-real-ip`, `cf-connecting-ip`, or any other single-value header name:
//!   that header, set by the trusted proxy (use `cf-connecting-ip` only when
//!   the origin is reachable exclusively through Cloudflare).
//! * `none`: ignore all forwarded headers.
//!
//! A direct (untrusted) peer always resolves to its own socket address.

use axum::http::HeaderMap;
use once_cell::sync::Lazy;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        let (addr, prefix) = match raw.split_once('/') {
            Some((a, p)) => (
                a.trim().parse::<IpAddr>().ok()?,
                p.trim().parse::<u8>().ok()?,
            ),
            None => {
                let addr = raw.parse::<IpAddr>().ok()?;
                let full = if addr.is_ipv4() { 32 } else { 128 };
                (addr, full)
            }
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        Some(Self { addr, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, normalize(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RealIpHeader {
    XForwardedFor,
    Single(String),
    None,
}

#[derive(Debug, Clone)]
struct Policy {
    extra_trusted: Vec<Cidr>,
    header: RealIpHeader,
}

impl Policy {
    fn from_values(trusted: Option<&str>, header: Option<&str>) -> Self {
        let extra_trusted = trusted
            .unwrap_or_default()
            .split(',')
            .filter_map(|item| {
                let parsed = Cidr::parse(item);
                if parsed.is_none() && !item.trim().is_empty() {
                    tracing::warn!("RELAYPANEL_TRUSTED_PROXIES: ignoring invalid entry {item:?}");
                }
                parsed
            })
            .collect();
        let header = match header.map(|h| h.trim().to_ascii_lowercase()) {
            None => RealIpHeader::XForwardedFor,
            Some(h) if h.is_empty() || h == "x-forwarded-for" => RealIpHeader::XForwardedFor,
            Some(h) if h == "none" || h == "off" => RealIpHeader::None,
            Some(h) => RealIpHeader::Single(h),
        };
        Self {
            extra_trusted,
            header,
        }
    }

    fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        is_local_proxy(ip) || self.extra_trusted.iter().any(|c| c.contains(ip))
    }
}

static POLICY: Lazy<Policy> = Lazy::new(|| {
    Policy::from_values(
        std::env::var("RELAYPANEL_TRUSTED_PROXIES").ok().as_deref(),
        std::env::var("RELAYPANEL_REAL_IP_HEADER").ok().as_deref(),
    )
});

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Same-host or private-network peers that a self-hosted reverse proxy (or a
/// Compose bridge network) connects from.
fn is_local_proxy(ip: IpAddr) -> bool {
    match normalize(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                // fc00::/7 unique-local
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // fe80::/10 link-local
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Parse one forwarded-header value into an IP, tolerating `for=`, quotes,
/// brackets and an optional port.
pub(crate) fn parse_forwarded_ip(value: &str) -> Option<IpAddr> {
    let mut value = value.trim();
    if value
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("for="))
    {
        value = &value[4..];
    }
    value = value.trim().trim_matches('"');
    if value.eq_ignore_ascii_case("unknown") || value.starts_with('_') {
        return None;
    }
    value
        .parse::<IpAddr>()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
        .or_else(|| {
            value
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .and_then(|v| v.parse::<IpAddr>().ok())
        })
        .map(normalize)
}

fn resolve_with(policy: &Policy, headers: &HeaderMap, peer: IpAddr) -> IpAddr {
    let peer = normalize(peer);
    if !policy.is_trusted_proxy(peer) {
        return peer;
    }
    match &policy.header {
        RealIpHeader::None => peer,
        RealIpHeader::XForwardedFor => {
            // Flatten every X-Forwarded-For header in order, then walk from
            // the right: skip hops that are our own trusted proxies and take
            // the first one that is not.
            let hops: Vec<IpAddr> = headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .filter_map(parse_forwarded_ip)
                .collect();
            for hop in hops.iter().rev() {
                if !policy.is_trusted_proxy(*hop) {
                    return *hop;
                }
            }
            // Every hop is a trusted/private address (e.g. a LAN client):
            // the left-most one is the closest we have to the client.
            hops.first().copied().unwrap_or(peer)
        }
        RealIpHeader::Single(name) => headers
            .get(name.as_str())
            .and_then(|v| v.to_str().ok())
            .and_then(parse_forwarded_ip)
            .unwrap_or(peer),
    }
}

/// Resolve the client IP for a request received from `peer`.
pub(crate) fn resolve_client_ip(headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    resolve_with(&POLICY, headers, peer.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.append(*k, v.parse().unwrap());
        }
        map
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn untrusted_peer_ignores_all_forwarded_headers() {
        let p = Policy::from_values(None, None);
        let headers = h(&[
            ("x-forwarded-for", "198.51.100.7"),
            ("cf-connecting-ip", "198.51.100.8"),
            ("x-real-ip", "198.51.100.9"),
        ]);
        assert_eq!(
            resolve_with(&p, &headers, ip("203.0.113.5")),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn trusted_proxy_uses_rightmost_untrusted_xff_hop() {
        let p = Policy::from_values(None, None);
        // Client forged "192.0.2.66"; the proxy appended the real address.
        let headers = h(&[(
            "x-forwarded-for",
            "192.0.2.66, 2402:4e00:c013:8600::7, 172.18.0.4",
        )]);
        assert_eq!(
            resolve_with(&p, &headers, ip("172.18.0.3")),
            ip("2402:4e00:c013:8600::7")
        );
        assert_eq!(resolve_with(&p, &h(&[]), ip("127.0.0.1")), ip("127.0.0.1"));
    }

    #[test]
    fn configured_single_header_and_extra_trusted_cidr() {
        let p = Policy::from_values(Some("203.0.113.0/24, bogus"), Some("CF-Connecting-IP"));
        let headers = h(&[
            ("cf-connecting-ip", "198.51.100.8"),
            ("x-forwarded-for", "198.51.100.9"),
        ]);
        assert_eq!(
            resolve_with(&p, &headers, ip("203.0.113.77")),
            ip("198.51.100.8")
        );
        // Outside the CIDR: untrusted.
        assert_eq!(
            resolve_with(&p, &headers, ip("198.51.100.201")),
            ip("198.51.100.201")
        );
        let off = Policy::from_values(None, Some("none"));
        assert_eq!(
            resolve_with(&off, &headers, ip("127.0.0.1")),
            ip("127.0.0.1")
        );
    }

    #[test]
    fn ipv4_mapped_peer_is_normalized() {
        let p = Policy::from_values(None, None);
        let headers = h(&[("x-forwarded-for", "198.51.100.9")]);
        assert_eq!(
            resolve_with(&p, &headers, ip("::ffff:127.0.0.1")),
            ip("198.51.100.9")
        );
    }
}
