// SPDX-License-Identifier: Apache-2.0

//! Optional upstream proxy pinning (DNS-label suffixes + IPv4/IPv6 CIDR) and
//! destination host validation (loopback/unspecified SSRF protection).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::PolicyError;

/// IPv4 or IPv6 network CIDR prefix (stdlib-only, checked bit operations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpNet {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl IpNet {
    /// Parses a bare IP (`161.48.11.181`, `2001:db8::1`) or CIDR (`161.48.0.0/16`).
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        let trimmed = raw.trim();
        let (addr_part, prefix_opt) = match trimmed.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (trimmed, None),
        };
        let addr_clean = strip_ipv6_brackets(addr_part);
        let ip: IpAddr = addr_clean
            .parse()
            .map_err(|_| PolicyError::InvalidProxyPinRule(raw.to_owned()))?;

        match ip {
            IpAddr::V4(v4) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| PolicyError::InvalidProxyPinRule(raw.to_owned()))?,
                    None => 32,
                };
                if prefix_len > 32 {
                    return Err(PolicyError::InvalidProxyPinRule(raw.to_owned()));
                }
                let mask = ipv4_mask(prefix_len);
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len = match prefix_opt {
                    Some(p) => p
                        .parse::<u8>()
                        .map_err(|_| PolicyError::InvalidProxyPinRule(raw.to_owned()))?,
                    None => 128,
                };
                if prefix_len > 128 {
                    return Err(PolicyError::InvalidProxyPinRule(raw.to_owned()));
                }
                let mask = ipv6_mask(prefix_len);
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    prefix_len,
                })
            }
        }
    }

    /// Returns `true` if `ip` lies within this CIDR range.
    #[must_use]
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & ipv4_mask(prefix_len)) == network,
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & ipv6_mask(prefix_len)) == network,
            // Also allow IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) against IPv4 CIDRs.
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & ipv4_mask(prefix_len)) == network),
            _ => false,
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv4Addr::from(network)),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv6Addr::from(network)),
        }
    }
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX
            .checked_shl(u32::from(32u8.saturating_sub(prefix_len)))
            .unwrap_or(0)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX
            .checked_shl(u32::from(128u8.saturating_sub(prefix_len)))
            .unwrap_or(0)
    }
}

/// One optional upstream proxy pinning rule (`--allowed-proxies` / HKLM `AllowedProxies`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyPinRule {
    /// Strict DNS-label suffix stored lowercase without leading/trailing dot (e.g. `"alize"`
    /// for `.alize`, matching `proxy.alize` and `a.b.alize` while rejecting `evilalize`).
    DnsSuffix(String),
    /// Exact DNS hostname stored lowercase without trailing dot (when rule has no leading `.`).
    ExactHost(String),
    /// Literal IPv4/IPv6 address or CIDR network range.
    IpCidr(IpNet),
}

impl ProxyPinRule {
    /// Parses a single proxy pinning entry:
    /// - IP or CIDR (`161.48.11.181`, `161.48.0.0/16`, `2001:db8::/32`)
    /// - Leading-dot DNS suffix (`.alize`, `.finances.gouv.fr`)
    /// - Exact DNS hostname (`proxy.example.org`)
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PolicyError::InvalidProxyPinRule(raw.to_owned()));
        }

        if let Ok(net) = IpNet::parse(trimmed) {
            return Ok(Self::IpCidr(net));
        }
        // If it contained `/` but failed `IpNet::parse`, reject rather than misparsing as DNS.
        if trimmed.contains('/') {
            return Err(PolicyError::InvalidProxyPinRule(raw.to_owned()));
        }

        if let Some(rest) = trimmed.strip_prefix('.') {
            let normalized = normalize_dns_name(rest)
                .ok_or_else(|| PolicyError::InvalidProxyPinRule(raw.to_owned()))?;
            return Ok(Self::DnsSuffix(normalized));
        }

        let normalized = normalize_dns_name(trimmed)
            .ok_or_else(|| PolicyError::InvalidProxyPinRule(raw.to_owned()))?;
        Ok(Self::ExactHost(normalized))
    }

    /// Returns `true` if `host` (DNS hostname or literal IP) satisfies this rule.
    #[must_use]
    pub fn matches(&self, host: &str) -> bool {
        if let Some(ip) = parse_literal_ip(host) {
            return match self {
                Self::IpCidr(net) => net.contains(ip),
                Self::DnsSuffix(_) | Self::ExactHost(_) => false,
            };
        }

        let Some(normalized) = normalize_dns_name(host) else {
            return false;
        };

        match self {
            Self::DnsSuffix(suffix) => {
                // Strictly require at least one subdomain label before `.suffix` so
                // `.alize` matches `http.proxyvip.alize` and NOT `alize` or `evilalize`.
                normalized
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
            }
            Self::ExactHost(exact) => normalized == *exact,
            Self::IpCidr(_) => false,
        }
    }
}

impl fmt::Display for ProxyPinRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DnsSuffix(s) => write!(f, ".{s}"),
            Self::ExactHost(h) => f.write_str(h),
            Self::IpCidr(net) => write!(f, "{net}"),
        }
    }
}

/// Parses a comma- or semicolon-delimited list of proxy pinning rules.
pub fn parse_proxy_pin_list(raw: &str) -> Result<Vec<ProxyPinRule>, PolicyError> {
    let mut rules = Vec::new();
    for token in raw.split([',', ';']) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        rules.push(ProxyPinRule::parse(trimmed)?);
    }
    Ok(rules)
}

/// Evaluates whether an upstream proxy `host` is permitted under optional `allowed_proxies`.
///
/// When `rules` is empty (default generic mode), returns `true` (follow live PAC verbatim).
#[must_use]
pub fn is_proxy_allowed(host: &str, rules: &[ProxyPinRule]) -> bool {
    if rules.is_empty() {
        return true;
    }
    rules.iter().any(|rule| rule.matches(host))
}

/// Parses a literal IPv4 or IPv6 address (stripping optional `[...]` brackets).
#[must_use]
pub fn parse_literal_ip(host: &str) -> Option<IpAddr> {
    let trimmed = strip_ipv6_brackets(host.trim());
    trimmed.parse::<IpAddr>().ok()
}

/// Strips a single pair of enclosing `[` `]` brackets from an IPv6 literal if present.
#[must_use]
pub fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// Validates and normalizes an ASCII DNS hostname (lowercase, single optional trailing dot stripped).
///
/// Rejects empty names, consecutive dots (`foo..bar`), leading dots, labels > 63 chars,
/// leading/trailing hyphens, IPv4-only numeric dotted quads (handled by [`parse_literal_ip`]),
/// and any non-LDH / control / whitespace characters.
#[must_use]
pub fn normalize_dns_name(host: &str) -> Option<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let without_root_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_root_dot.is_empty() || without_root_dot.ends_with('.') {
        return None;
    }
    if without_root_dot.parse::<IpAddr>().is_ok() {
        return None;
    }

    let mut out = String::with_capacity(without_root_dot.len());
    for (idx, label) in without_root_dot.split('.').enumerate() {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        if idx > 0 {
            out.push('.');
        }
        out.push_str(&label.to_ascii_lowercase());
    }
    Some(out)
}

/// Returns `true` if the requested destination target is a forbidden loopback or
/// unspecified address (SSRF / proxy self-loop guard), including scoped IPv6 literals
/// (`[::1%1]`, `::1%eth0`) and alternate `inet_aton` numeric IPv4 representations
/// (`127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`).
#[must_use]
pub fn is_forbidden_target_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return true;
    }

    if let Some(ip) = parse_literal_ip(trimmed) {
        return is_forbidden_ip(ip);
    }

    // Handle RFC 6874 / OS scoped IPv6 literals such as `[::1%1]` or `::1%eth0`.
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Some((addr_part, _zone)) = unbracketed.split_once('%')
        && let Some(ip) = parse_literal_ip(addr_part)
    {
        return is_forbidden_ip(ip);
    }

    if let Some(v4) = parse_noncanonical_ipv4(trimmed) {
        return is_forbidden_ip(IpAddr::V4(v4));
    }

    let lower = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

/// Returns `true` if `ip` is loopback, unspecified, or an IPv4-mapped loopback/unspecified address.
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    }
}

/// Parses BSD/POSIX `inet_aton`-style alternate numeric IPv4 hostnames (1–4 dot-separated
/// decimal, `0`-prefixed octal, or `0x`-prefixed hex parts).
fn parse_noncanonical_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = [0u64; 4];
    for (idx, part) in parts.iter().enumerate() {
        let v = parse_inet_aton_part(part)?;
        if let Some(slot) = vals.get_mut(idx) {
            *slot = v;
        }
    }
    let [a, b, c, d] = vals;
    let combined: u32 = match parts.len() {
        1 => u32::try_from(a).ok()?,
        2 => {
            if a > 0xff || b > 0x00ff_ffff {
                return None;
            }
            ((a as u32) << 24) | (b as u32)
        }
        3 => {
            if a > 0xff || b > 0xff || c > 0xffff {
                return None;
            }
            ((a as u32) << 24) | ((b as u32) << 16) | (c as u32)
        }
        4 => {
            if a > 0xff || b > 0xff || c > 0xff || d > 0xff {
                return None;
            }
            ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | (d as u32)
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(combined))
}

fn parse_inet_aton_part(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    if part.starts_with('0') && part.len() > 1 {
        if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        return u64::from_str_radix(part, 8).ok();
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::{
        IpNet, ProxyPinRule, is_forbidden_target_host, is_proxy_allowed, normalize_dns_name,
        parse_literal_ip, parse_proxy_pin_list,
    };

    #[test]
    fn empty_allowed_proxies_permits_all_pac_hosts_and_literal_ips() {
        assert!(is_proxy_allowed("http-pbind.proxyvip.alize", &[]));
        assert!(is_proxy_allowed("161.48.11.181", &[]));
        assert!(is_proxy_allowed("proxy.any-org.example", &[]));
    }

    #[test]
    fn dns_suffix_enforces_strict_label_boundary() {
        let rules = parse_proxy_pin_list(".alize, .finances.gouv.fr").expect("valid rules");
        assert!(is_proxy_allowed("http-pbind.proxyvip.alize", &rules));
        assert!(is_proxy_allowed("HTTP.PROXYVIP.ALIZE.", &rules));
        assert!(is_proxy_allowed("proxy.finances.gouv.fr", &rules));

        // Spoofing / boundary bypass attempts MUST fail.
        assert!(!is_proxy_allowed("evilalize", &rules));
        assert!(!is_proxy_allowed("proxy.evilalize", &rules));
        assert!(!is_proxy_allowed("alize", &rules));
        assert!(!is_proxy_allowed("alize.attacker.com", &rules));
        assert!(!is_proxy_allowed("foo..alize", &rules));
        assert!(!is_proxy_allowed("161.48.11.181", &rules));
    }

    #[test]
    fn ip_and_cidr_pinning_matches_literal_ader_proxies() {
        let rules = parse_proxy_pin_list(".alize, 161.48.0.0/16, 172.24.13.36, 2001:db8::/32")
            .expect("valid rules");

        assert!(is_proxy_allowed("161.48.11.181", &rules));
        assert!(is_proxy_allowed("161.48.20.167", &rules));
        assert!(is_proxy_allowed("161.48.17.225", &rules));
        assert!(is_proxy_allowed("172.24.13.36", &rules));
        assert!(is_proxy_allowed("[2001:db8::1]", &rules));
        assert!(is_proxy_allowed("http.proxyvip.alize", &rules));

        assert!(!is_proxy_allowed("161.49.11.181", &rules));
        assert!(!is_proxy_allowed("172.24.13.37", &rules));
        assert!(!is_proxy_allowed("proxy.attacker.invalid", &rules));
    }

    #[test]
    fn rejects_malformed_pin_rules() {
        assert!(ProxyPinRule::parse("").is_err());
        assert!(ProxyPinRule::parse(".").is_err());
        assert!(ProxyPinRule::parse("*.alize").is_err());
        assert!(ProxyPinRule::parse("161.48.0.0/33").is_err());
        assert!(ProxyPinRule::parse("2001:db8::/129").is_err());
        assert!(ProxyPinRule::parse("not-an-ip/24").is_err());
        assert!(IpNet::parse("10.0.0.0/0").is_ok());
    }

    #[test]
    fn literal_ip_detection_and_dns_normalization() {
        assert!(parse_literal_ip("161.48.11.181").is_some());
        assert!(parse_literal_ip("[::1]").is_some());
        assert!(parse_literal_ip("http.proxyvip.alize").is_none());

        assert_eq!(
            normalize_dns_name("HTTP.ProxyVIP.ALIZE."),
            Some("http.proxyvip.alize".to_owned())
        );
        assert_eq!(normalize_dns_name("161.48.11.181"), None);
        assert_eq!(normalize_dns_name("bad..host"), None);
        assert_eq!(normalize_dns_name("-leading.alize"), None);
    }

    #[test]
    fn forbids_loopback_and_unspecified_ssrf_targets() {
        assert!(is_forbidden_target_host("127.0.0.1"));
        assert!(is_forbidden_target_host("127.255.0.1"));
        assert!(is_forbidden_target_host("::1"));
        assert!(is_forbidden_target_host("[::1]"));
        assert!(is_forbidden_target_host("0.0.0.0"));
        assert!(is_forbidden_target_host("::"));
        assert!(is_forbidden_target_host("[::ffff:127.0.0.1]"));
        assert!(is_forbidden_target_host("[::1%1]"));
        assert!(is_forbidden_target_host("::1%eth0"));
        assert!(is_forbidden_target_host("[::ffff:127.0.0.1%1]"));
        assert!(is_forbidden_target_host("localhost"));
        assert!(is_forbidden_target_host("LOCALHOST."));
        assert!(is_forbidden_target_host("api.localhost"));
        // Alternate inet_aton numeric loopback/unspecified forms
        assert!(is_forbidden_target_host("127.1"));
        assert!(is_forbidden_target_host("127.0.1"));
        assert!(is_forbidden_target_host("2130706433"));
        assert!(is_forbidden_target_host("0x7f000001"));
        assert!(is_forbidden_target_host("0177.0.0.1"));
        assert!(is_forbidden_target_host("0"));
        assert!(is_forbidden_target_host("0x0"));

        assert!(!is_forbidden_target_host("github.com"));
        assert!(!is_forbidden_target_host("mel.finances.gouv.fr"));
        assert!(!is_forbidden_target_host("161.48.11.181"));
    }
}
