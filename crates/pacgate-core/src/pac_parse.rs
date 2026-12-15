// SPDX-License-Identifier: Apache-2.0

//! Parsers for WinHTTP proxy result strings (`WINHTTP_PROXY_INFO.lpszProxy`) and
//! WinINet/IE static proxy bypass rules.

use crate::error::PacError;
use crate::traits::ProxyHop;

/// Parses a WinHTTP proxy string (`WINHTTP_PROXY_INFO.lpszProxy` or static IE `lpszProxy`)
/// for `target_scheme` (`"http"` or `"https"`) into an ordered list of [`ProxyHop`]s.
///
/// Handles all Windows forms:
/// - Bare `host:port` (DNS or literal IPv4/IPv6, e.g. `161.48.11.181:8080`)
/// - Semicolon- or whitespace-separated failover lists
/// - Scheme-prefixed entries (`http=host:8080;https=host:8443` or `http://host:8080`)
/// - PAC-style directives (`PROXY host:port; DIRECT`)
///
/// Explicitly rejects `SOCKS` / `SOCKS4` / `SOCKS5` schemes rather than silently bypassing.
pub fn parse_winhttp_proxy_list(raw: &str, target_scheme: &str) -> Result<Vec<ProxyHop>, PacError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(vec![ProxyHop::Direct]);
    }

    let mut scheme_specific: Vec<ProxyHop> = Vec::new();
    let mut generic: Vec<ProxyHop> = Vec::new();
    let mut saw_any_scheme_prefix = false;
    let mut saw_socks_scheme = false;

    for segment in trimmed.split(';') {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }

        // Handle PAC-style keywords (`DIRECT`, `PROXY host:port`, `HTTPS host:port`, `SOCKS ...`).
        if seg.eq_ignore_ascii_case("DIRECT") {
            generic.push(ProxyHop::Direct);
            continue;
        }
        if let Some((keyword, rest)) = split_pac_directive(seg) {
            if keyword.eq_ignore_ascii_case("PROXY") || keyword.eq_ignore_ascii_case("HTTP") {
                generic.push(parse_proxy_host_port(rest.trim())?);
                continue;
            }
            if keyword.eq_ignore_ascii_case("SOCKS")
                || keyword.eq_ignore_ascii_case("SOCKS4")
                || keyword.eq_ignore_ascii_case("SOCKS5")
                || keyword.eq_ignore_ascii_case("HTTPS")
            {
                return Err(PacError::UnsupportedProxyScheme(keyword.to_owned()));
            }
        }

        // Handle WinINet/WinHTTP scheme-qualified lists (`http=h:p;https=h:p` OR
        // whitespace-separated `http=h:p https=h:p socks=h:p`).
        if seg.contains('=') {
            for token in seg.split_whitespace() {
                if let Some((scheme, value)) = token.split_once('=') {
                    saw_any_scheme_prefix = true;
                    let scheme_lower = scheme.trim().to_ascii_lowercase();
                    let val = value.trim();
                    if scheme_lower == "socks"
                        || scheme_lower == "socks4"
                        || scheme_lower == "socks5"
                    {
                        saw_socks_scheme = true;
                        if target_scheme.eq_ignore_ascii_case(&scheme_lower) {
                            return Err(PacError::UnsupportedProxyScheme(scheme_lower));
                        }
                        continue;
                    }
                    if scheme_lower.eq_ignore_ascii_case(target_scheme) {
                        scheme_specific.push(parse_proxy_entry(val)?);
                    }
                } else if token.eq_ignore_ascii_case("DIRECT") {
                    generic.push(ProxyHop::Direct);
                } else {
                    generic.push(parse_proxy_entry(token)?);
                }
            }
            continue;
        }

        // Bare whitespace-separated host:port or scheme://host:port entries.
        for item in seg.split_whitespace() {
            if item.eq_ignore_ascii_case("DIRECT") {
                generic.push(ProxyHop::Direct);
            } else {
                generic.push(parse_proxy_entry(item)?);
            }
        }
    }

    if !scheme_specific.is_empty() {
        return Ok(scheme_specific);
    }
    if !generic.is_empty() {
        return Ok(generic);
    }
    if saw_socks_scheme {
        // Fail closed: a SOCKS-only static configuration must NEVER silently downgrade to DIRECT.
        return Err(PacError::UnsupportedProxyScheme("socks".to_owned()));
    }
    if saw_any_scheme_prefix {
        // Static proxy configured only for another protocol (e.g. ftp=...) → DIRECT for this scheme.
        return Ok(vec![ProxyHop::Direct]);
    }
    Err(PacError::InvalidProxyEntry(raw.to_owned()))
}

fn split_pac_directive(seg: &str) -> Option<(&str, &str)> {
    let mut parts = seg.splitn(2, char::is_whitespace);
    let first = parts.next()?;
    let second = parts.next()?.trim();
    if second.is_empty() {
        return None;
    }
    if first.eq_ignore_ascii_case("PROXY")
        || first.eq_ignore_ascii_case("HTTP")
        || first.eq_ignore_ascii_case("HTTPS")
        || first.eq_ignore_ascii_case("SOCKS")
        || first.eq_ignore_ascii_case("SOCKS4")
        || first.eq_ignore_ascii_case("SOCKS5")
    {
        Some((first, second))
    } else {
        None
    }
}

fn parse_proxy_entry(item: &str) -> Result<ProxyHop, PacError> {
    let trimmed = item.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        if scheme.eq_ignore_ascii_case("http") {
            let authority = rest.split('/').next().unwrap_or(rest);
            return parse_proxy_host_port(authority);
        }
        return Err(PacError::UnsupportedProxyScheme(scheme.to_owned()));
    }
    parse_proxy_host_port(trimmed)
}

fn parse_proxy_host_port(raw: &str) -> Result<ProxyHop, PacError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(PacError::InvalidProxyEntry(raw.to_owned()));
    }

    let (host, port) = if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let (ip, rest) = after_bracket
            .split_once(']')
            .ok_or_else(|| PacError::InvalidProxyEntry(raw.to_owned()))?;
        let port = if rest.is_empty() {
            80
        } else {
            let port_str = rest
                .strip_prefix(':')
                .ok_or_else(|| PacError::InvalidProxyEntry(raw.to_owned()))?;
            port_str
                .parse::<u16>()
                .map_err(|_| PacError::InvalidProxyEntry(raw.to_owned()))?
        };
        (ip.to_owned(), port)
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            return Err(PacError::InvalidProxyEntry(raw.to_owned()));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| PacError::InvalidProxyEntry(raw.to_owned()))?;
        (h.to_owned(), port)
    } else {
        (trimmed.to_owned(), 80)
    };

    if host.is_empty() || port == 0 {
        return Err(PacError::InvalidProxyEntry(raw.to_owned()));
    }

    Ok(ProxyHop::HttpProxy { host, port })
}

/// Evaluates whether destination `host` matches a WinINet/IE static proxy bypass list
/// (`lpszProxyBypass`, semicolon- or whitespace-separated).
#[must_use]
pub fn host_matches_ie_bypass(host: &str, bypass_list: &str) -> bool {
    let host_trimmed = host.trim();
    let host_unbracketed = host_trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_trimmed);
    let host_lower = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return false;
    }

    for token in bypass_list.split([';', ' ', '\t']) {
        let entry = token.trim().to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        if entry == "<local>" {
            if !host_lower.contains('.') && !host_lower.contains(':') {
                return true;
            }
            continue;
        }
        // Strip optional scheme (`http://`) and trailing `:port` while preserving IPv6 literals.
        let without_scheme = entry
            .split_once("://")
            .map_or(entry.as_str(), |(_, rest)| rest);
        let pattern = if let Some(rest) = without_scheme.strip_prefix('[') {
            if let Some((inner, after)) = rest.split_once(']') {
                if after.is_empty()
                    || after
                        .strip_prefix(':')
                        .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                {
                    inner
                } else {
                    without_scheme
                }
            } else {
                without_scheme
            }
        } else if without_scheme.bytes().filter(|&b| b == b':').count() > 1 {
            // Bare IPv6 literal or IPv6 wildcard pattern (multiple colons): never strip trailing hextet.
            without_scheme
        } else {
            without_scheme
                .rsplit_once(':')
                .filter(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .map_or(without_scheme, |(h, _)| h)
        }
        .trim_end_matches('.');

        if wildcard_match(pattern, &host_lower) {
            return true;
        }
        // WinINet treats `.example.com` as matching `foo.example.com`.
        if let Some(suffix) = pattern.strip_prefix('.')
            && host_lower
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'))
        {
            return true;
        }
    }
    false
}

/// Simple iterative `*` wildcard matcher (bounded O(n*m), zero recursion / stack overflow risk).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if let (Some(&pb), Some(&tb)) = (p.get(pi), t.get(ti)) {
            if pb == b'*' {
                star_pi = Some(pi);
                star_ti = ti;
                pi = pi.saturating_add(1);
                continue;
            }
            if pb == tb {
                pi = pi.saturating_add(1);
                ti = ti.saturating_add(1);
                continue;
            }
        }
        if let Some(sp) = star_pi {
            pi = sp.saturating_add(1);
            star_ti = star_ti.saturating_add(1);
            ti = star_ti;
        } else {
            return false;
        }
    }

    while p.get(pi) == Some(&b'*') {
        pi = pi.saturating_add(1);
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::{host_matches_ie_bypass, parse_winhttp_proxy_list};
    use crate::error::PacError;
    use crate::traits::ProxyHop;

    #[test]
    fn parses_winhttp_failover_and_literal_ipv4_proxies() {
        let hops = parse_winhttp_proxy_list(
            "http-pbind.proxyvip.alize:8080;161.48.11.181:8080;161.48.17.225:3128",
            "https",
        )
        .expect("valid list");
        assert_eq!(
            hops,
            vec![
                ProxyHop::HttpProxy {
                    host: "http-pbind.proxyvip.alize".to_owned(),
                    port: 8080
                },
                ProxyHop::HttpProxy {
                    host: "161.48.11.181".to_owned(),
                    port: 8080
                },
                ProxyHop::HttpProxy {
                    host: "161.48.17.225".to_owned(),
                    port: 3128
                },
            ]
        );
    }

    #[test]
    fn parses_pac_directives_and_scheme_qualified_entries() {
        let pac_hops =
            parse_winhttp_proxy_list("PROXY http-pbind.proxyvip.alize:8080; DIRECT", "https")
                .expect("valid PAC string");
        assert_eq!(
            pac_hops,
            vec![
                ProxyHop::HttpProxy {
                    host: "http-pbind.proxyvip.alize".to_owned(),
                    port: 8080
                },
                ProxyHop::Direct
            ]
        );

        let scheme_hops = parse_winhttp_proxy_list(
            "http=proxy-http.corp:8080;https=proxy-https.corp:8443",
            "https",
        )
        .expect("valid scheme list");
        assert_eq!(
            scheme_hops,
            vec![ProxyHop::HttpProxy {
                host: "proxy-https.corp".to_owned(),
                port: 8443
            }]
        );

        let ws_http = parse_winhttp_proxy_list("http=proxy1:8080 https=proxy2:8443", "http")
            .expect("whitespace-separated http");
        assert_eq!(
            ws_http,
            vec![ProxyHop::HttpProxy {
                host: "proxy1".to_owned(),
                port: 8080
            }]
        );
        let ws_https = parse_winhttp_proxy_list("http=proxy1:8080 https=proxy2:8443", "https")
            .expect("whitespace-separated https");
        assert_eq!(
            ws_https,
            vec![ProxyHop::HttpProxy {
                host: "proxy2".to_owned(),
                port: 8443
            }]
        );
    }

    #[test]
    fn rejects_socks_proxy_schemes() {
        assert!(matches!(
            parse_winhttp_proxy_list("SOCKS5 10.0.0.1:1080", "https"),
            Err(PacError::UnsupportedProxyScheme(_))
        ));
        assert!(matches!(
            parse_winhttp_proxy_list("socks5://10.0.0.1:1080", "https"),
            Err(PacError::UnsupportedProxyScheme(_))
        ));
        assert!(matches!(
            parse_winhttp_proxy_list("socks=127.0.0.1:1080", "https"),
            Err(PacError::UnsupportedProxyScheme(_))
        ));
        assert!(matches!(
            parse_winhttp_proxy_list("socks=127.0.0.1:1080", "http"),
            Err(PacError::UnsupportedProxyScheme(_))
        ));
        // Mixed list with valid http proxy still resolves http cleanly.
        assert_eq!(
            parse_winhttp_proxy_list("http=proxy.corp:8080;socks=127.0.0.1:1080", "http")
                .expect("http entry present"),
            vec![ProxyHop::HttpProxy {
                host: "proxy.corp".to_owned(),
                port: 8080
            }]
        );
    }

    #[test]
    fn matches_ie_static_bypass_patterns() {
        let bypass =
            "<local>;*.finances.gouv.fr;10.*;intranet.alize:8080;2001:db8::1;[2001:db8::2]:443";
        assert!(host_matches_ie_bypass("intranet", bypass));
        assert!(host_matches_ie_bypass("mel.finances.gouv.fr", bypass));
        assert!(host_matches_ie_bypass("10.20.30.40", bypass));
        assert!(host_matches_ie_bypass("intranet.alize", bypass));
        assert!(host_matches_ie_bypass("2001:db8::1", bypass));
        assert!(host_matches_ie_bypass("[2001:db8::1]", bypass));
        assert!(host_matches_ie_bypass("2001:db8::2", bypass));
        assert!(host_matches_ie_bypass("[2001:db8::2]", bypass));
        assert!(!host_matches_ie_bypass("2001:db8::3", "<local>"));
        assert!(!host_matches_ie_bypass("github.com", bypass));
    }
}
