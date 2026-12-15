// SPDX-License-Identifier: Apache-2.0

//! Strict HTTP/1.1 forward-proxy request & response head parser with bounded reads
//! and request-smuggling defenses.

use std::fmt;
use std::io::Read;

use crate::base64;
use crate::error::ParseError;

/// Result of reading a bounded HTTP/1.1 header block terminated by `\r\n\r\n`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadRead {
    /// Complete raw header bytes including the terminating `\r\n\r\n`.
    pub head: Vec<u8>,
    /// Any bytes already read from the socket immediately after `\r\n\r\n` (must be
    /// forwarded into the tunnel or body reader without loss).
    pub leftover: Vec<u8>,
}

/// Reads an HTTP header block up to `max_bytes` until `\r\n\r\n` is encountered.
pub fn read_head<R: Read>(reader: &mut R, max_bytes: usize) -> Result<HeadRead, ParseError> {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    let mut chunk = [0u8; 4096];

    loop {
        if let Some(end_idx) = find_header_end(&buf) {
            let split_at = end_idx.saturating_add(4);
            if split_at > max_bytes {
                return Err(ParseError::HeadersTooLarge { limit: max_bytes });
            }
            let leftover = buf.split_off(split_at);
            return Ok(HeadRead {
                head: buf,
                leftover,
            });
        }
        if buf.len() >= max_bytes {
            return Err(ParseError::HeadersTooLarge { limit: max_bytes });
        }

        let remaining = max_bytes.saturating_sub(buf.len());
        let to_read = remaining.min(chunk.len());
        let Some(slice) = chunk.get_mut(..to_read) else {
            return Err(ParseError::HeadersTooLarge { limit: max_bytes });
        };

        let n = match reader.read(slice) {
            Ok(0) => return Err(ParseError::UnexpectedEof),
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(ParseError::Io(err.to_string())),
        };
        if let Some(read_bytes) = slice.get(..n) {
            buf.extend_from_slice(read_bytes);
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Supported HTTP/1.1 proxy methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Connect,
    Get,
    Head,
    Post,
    Put,
    Delete,
    Options,
    Patch,
}

impl HttpMethod {
    /// Parses a method token (exact uppercase per RFC 9110).
    pub fn parse(raw: &str) -> Result<Self, ParseError> {
        match raw {
            "CONNECT" => Ok(Self::Connect),
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "DELETE" => Ok(Self::Delete),
            "OPTIONS" => Ok(Self::Options),
            "PATCH" => Ok(Self::Patch),
            other => Err(ParseError::UnsupportedMethod(other.to_owned())),
        }
    }

    /// Returns the wire method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "CONNECT",
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
            Self::Patch => "PATCH",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated HTTP request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestTarget {
    /// HTTPS `CONNECT host:port` authority.
    Connect { host: String, port: u16 },
    /// Plain-HTTP absolute URI (`http://host[:port]/path[?query]`).
    AbsoluteHttp {
        host: String,
        port: u16,
        path_and_query: String,
        full_uri: String,
    },
}

impl RequestTarget {
    /// Returns the destination host (without IPv6 brackets if bracketed).
    #[must_use]
    pub fn host(&self) -> &str {
        match self {
            Self::Connect { host, .. } | Self::AbsoluteHttp { host, .. } => host.as_str(),
        }
    }

    /// Returns the destination TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Connect { port, .. } | Self::AbsoluteHttp { port, .. } => *port,
        }
    }

    /// Returns the URL passed to WinHTTP PAC evaluation.
    #[must_use]
    pub fn pac_url(&self) -> String {
        match self {
            Self::Connect { host, port } => {
                let formatted_host = format_host_for_authority(host);
                if *port == 443 {
                    format!("https://{formatted_host}/")
                } else {
                    format!("https://{formatted_host}:{port}/")
                }
            }
            Self::AbsoluteHttp { full_uri, .. } => full_uri.clone(),
        }
    }

    /// Returns the `host:port` authority string formatted for HTTP/1.1 `CONNECT` or `Host`.
    #[must_use]
    pub fn authority(&self) -> String {
        format!("{}:{}", format_host_for_authority(self.host()), self.port())
    }
}

/// Formats an IPv6 literal with brackets and leaves hostnames / IPv4 unchanged.
#[must_use]
pub fn format_host_for_authority(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Validated single HTTP header field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeader {
    pub name: String,
    pub value: String,
}

/// Body framing determined strictly from request or response headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

/// Parsed HTTP/1.1 proxy request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRequest {
    pub method: HttpMethod,
    pub target: RequestTarget,
    pub version: String,
    pub headers: Vec<HttpHeader>,
    pub framing: BodyFraming,
}

/// Parsed HTTP/1.1 upstream response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedResponse {
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<HttpHeader>,
    pub framing: BodyFraming,
    pub connection_close: bool,
}

/// Parsed `Proxy-Authenticate` `Negotiate` status from a `407` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiateChallenge {
    /// Upstream did NOT advertise `Negotiate` (e.g., NTLM or Basic only).
    NotOffered,
    /// Upstream advertised bare `Proxy-Authenticate: Negotiate` (initial challenge).
    OfferedBare,
    /// Upstream advertised `Proxy-Authenticate: Negotiate <token>` (continuation leg).
    OfferedWithToken(Vec<u8>),
}

/// Parses and validates an HTTP/1.1 proxy request header block.
pub fn parse_request_head(head: &[u8]) -> Result<ParsedRequest, ParseError> {
    let text = std::str::from_utf8(head).map_err(|_| ParseError::MalformedStartLine)?;
    let trimmed = text
        .strip_suffix("\r\n\r\n")
        .ok_or(ParseError::MalformedStartLine)?;

    let mut lines = trimmed.split("\r\n");
    let start_line = lines.next().ok_or(ParseError::MalformedStartLine)?;
    let mut parts = start_line.split(' ');
    let method_str = parts.next().ok_or(ParseError::MalformedStartLine)?;
    let target_str = parts.next().ok_or(ParseError::MalformedStartLine)?;
    let version_str = parts.next().ok_or(ParseError::MalformedStartLine)?;
    if parts.next().is_some() {
        return Err(ParseError::MalformedStartLine);
    }

    let method = HttpMethod::parse(method_str)?;
    if version_str != "HTTP/1.1" && version_str != "HTTP/1.0" {
        return Err(ParseError::UnsupportedHttpVersion(version_str.to_owned()));
    }

    let target = match method {
        HttpMethod::Connect => parse_connect_authority(target_str)?,
        _ => parse_absolute_http_uri(target_str)?,
    };

    let headers = parse_headers(lines)?;
    let framing = determine_request_framing(method, &headers)?;

    Ok(ParsedRequest {
        method,
        target,
        version: version_str.to_owned(),
        headers,
        framing,
    })
}

/// Parses and validates an upstream HTTP/1.x response header block.
pub fn parse_response_head(
    head: &[u8],
    request_method: HttpMethod,
    is_connect: bool,
) -> Result<ParsedResponse, ParseError> {
    let text = std::str::from_utf8(head).map_err(|_| ParseError::MalformedStartLine)?;
    let trimmed = text
        .strip_suffix("\r\n\r\n")
        .ok_or(ParseError::MalformedStartLine)?;

    let mut lines = trimmed.split("\r\n");
    let start_line = lines.next().ok_or(ParseError::MalformedStartLine)?;
    let (version_str, rest) = start_line
        .split_once(' ')
        .ok_or(ParseError::MalformedStartLine)?;
    if version_str != "HTTP/1.1" && version_str != "HTTP/1.0" {
        return Err(ParseError::UnsupportedHttpVersion(version_str.to_owned()));
    }
    let (status_str, reason_str) = match rest.split_once(' ') {
        Some((s, r)) => (s, r),
        None => (rest, ""),
    };
    if status_str.len() != 3 || !status_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::InvalidStatusCode);
    }
    let status = status_str
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidStatusCode)?;
    if !(100..=599).contains(&status) {
        return Err(ParseError::InvalidStatusCode);
    }
    if reason_str
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(ParseError::MalformedStartLine);
    }

    let headers = parse_headers(lines)?;
    let connection_close = response_signals_close(version_str, &headers);
    let framing = determine_response_framing(status, request_method, is_connect, &headers)?;

    Ok(ParsedResponse {
        version: version_str.to_owned(),
        status,
        reason: reason_str.to_owned(),
        headers,
        framing,
        connection_close,
    })
}

/// Parses `CONNECT host:port` authority, rejecting userinfo, paths, queries, and control chars.
fn parse_connect_authority(raw: &str) -> Result<RequestTarget, ParseError> {
    if raw.is_empty()
        || raw.contains('/')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('@')
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(ParseError::InvalidTargetAuthority);
    }

    let (host, port_str) = split_host_port_required(raw)?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidTargetAuthority)?;
    if port == 0 {
        return Err(ParseError::InvalidTargetAuthority);
    }
    validate_target_host(&host)?;

    Ok(RequestTarget::Connect { host, port })
}

/// Parses a plain-HTTP proxy absolute-URI (`http://host[:port][/path][?query]`).
fn parse_absolute_http_uri(raw: &str) -> Result<RequestTarget, ParseError> {
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(ParseError::InvalidAbsoluteUri);
    }

    let rest = raw
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("http://"))
        .and_then(|_| raw.get(7..))
        .ok_or(ParseError::InvalidAbsoluteUri)?;

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let auth = rest.get(..idx).ok_or(ParseError::InvalidAbsoluteUri)?;
            let tail = rest.get(idx..).ok_or(ParseError::InvalidAbsoluteUri)?;
            if tail.starts_with('?') {
                (auth, format!("/{tail}"))
            } else {
                (auth, tail.to_owned())
            }
        }
        None => (rest, "/".to_owned()),
    };

    if authority.is_empty() || authority.contains('@') || path_and_query.contains('#') {
        return Err(ParseError::InvalidAbsoluteUri);
    }

    let (host, port) = split_host_port_optional(authority, 80)?;
    if port == 0 {
        return Err(ParseError::InvalidAbsoluteUri);
    }
    validate_target_host(&host)?;

    let canonical_uri = if port == 80 {
        format!(
            "http://{}{}",
            format_host_for_authority(&host),
            path_and_query
        )
    } else {
        format!(
            "http://{}:{}{}",
            format_host_for_authority(&host),
            port,
            path_and_query
        )
    };

    Ok(RequestTarget::AbsoluteHttp {
        host,
        port,
        path_and_query,
        full_uri: canonical_uri,
    })
}

fn split_host_port_required(authority: &str) -> Result<(String, &str), ParseError> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip, rest) = after_bracket
            .split_once(']')
            .ok_or(ParseError::InvalidTargetAuthority)?;
        let port = rest
            .strip_prefix(':')
            .ok_or(ParseError::InvalidTargetAuthority)?;
        return Ok((ip.to_owned(), port));
    }

    let (host, port) = authority
        .rsplit_once(':')
        .ok_or(ParseError::InvalidTargetAuthority)?;
    if host.contains(':') {
        return Err(ParseError::InvalidTargetAuthority);
    }
    Ok((host.to_owned(), port))
}

fn split_host_port_optional(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), ParseError> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip, rest) = after_bracket
            .split_once(']')
            .ok_or(ParseError::InvalidAbsoluteUri)?;
        if rest.is_empty() {
            return Ok((ip.to_owned(), default_port));
        }
        let port_str = rest
            .strip_prefix(':')
            .ok_or(ParseError::InvalidAbsoluteUri)?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| ParseError::InvalidAbsoluteUri)?;
        return Ok((ip.to_owned(), port));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(ParseError::InvalidAbsoluteUri);
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| ParseError::InvalidAbsoluteUri)?;
        return Ok((host.to_owned(), port));
    }

    Ok((authority.to_owned(), default_port))
}

fn validate_target_host(host: &str) -> Result<(), ParseError> {
    if host.is_empty()
        || host.len() > 253
        || host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'@')
    {
        return Err(ParseError::InvalidTargetAuthority);
    }
    Ok(())
}

fn parse_headers<'a, I>(lines: I) -> Result<Vec<HttpHeader>, ParseError>
where
    I: Iterator<Item = &'a str>,
{
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            return Err(ParseError::MalformedHeaderLine);
        }
        // Reject obs-fold (leading SP/HTAB continuation) per RFC 9112 §5.2 anti-smuggling.
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseError::MalformedHeaderLine);
        }
        let (name, value_raw) = line
            .split_once(':')
            .ok_or(ParseError::MalformedHeaderLine)?;
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(ParseError::InvalidHeaderName);
        }
        let value = value_raw.trim_matches([' ', '\t']);
        if value
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(ParseError::InvalidHeaderValue);
        }
        headers.push(HttpHeader {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(headers)
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_content_length_headers(headers: &[HttpHeader]) -> Result<Option<u64>, ParseError> {
    let mut seen: Option<u64> = None;
    for h in headers {
        if !h.name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        // Reject comma-separated multiple values unless strictly identical digits,
        // and reject any sign/whitespace/non-digit characters (anti-smuggling).
        for part in h.value.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseError::InvalidContentLength);
            }
            let val = trimmed
                .parse::<u64>()
                .map_err(|_| ParseError::InvalidContentLength)?;
            if let Some(prev) = seen {
                if prev != val {
                    return Err(ParseError::ConflictingBodyFraming);
                }
            } else {
                seen = Some(val);
            }
        }
    }
    Ok(seen)
}

fn parse_transfer_encoding_headers(headers: &[HttpHeader]) -> Result<bool, ParseError> {
    let mut has_te = false;
    let mut chunked_count: usize = 0;
    for h in headers {
        if !h.name.eq_ignore_ascii_case("transfer-encoding") {
            continue;
        }
        has_te = true;
        for coding in h.value.split(',') {
            let trimmed = coding.trim();
            if trimmed.eq_ignore_ascii_case("chunked") {
                chunked_count = chunked_count.saturating_add(1);
            } else {
                return Err(ParseError::UnsupportedTransferEncoding);
            }
        }
    }
    if has_te && chunked_count != 1 {
        return Err(ParseError::UnsupportedTransferEncoding);
    }
    Ok(has_te)
}

fn determine_request_framing(
    method: HttpMethod,
    headers: &[HttpHeader],
) -> Result<BodyFraming, ParseError> {
    let content_length = parse_content_length_headers(headers)?;
    let has_chunked = parse_transfer_encoding_headers(headers)?;

    if has_chunked && content_length.is_some() {
        return Err(ParseError::ConflictingBodyFraming);
    }
    if method == HttpMethod::Connect {
        if has_chunked || content_length.is_some_and(|n| n > 0) {
            return Err(ParseError::ConflictingBodyFraming);
        }
        return Ok(BodyFraming::None);
    }
    if has_chunked {
        return Ok(BodyFraming::Chunked);
    }
    match content_length {
        Some(0) | None => Ok(BodyFraming::None),
        Some(len) => Ok(BodyFraming::ContentLength(len)),
    }
}

fn determine_response_framing(
    status: u16,
    request_method: HttpMethod,
    is_connect: bool,
    headers: &[HttpHeader],
) -> Result<BodyFraming, ParseError> {
    // 1xx, 204, 304, HEAD responses, and successful 2xx CONNECT responses have no HTTP body.
    if (100..200).contains(&status)
        || status == 204
        || status == 304
        || request_method == HttpMethod::Head
        || (is_connect && (200..300).contains(&status))
    {
        return Ok(BodyFraming::None);
    }

    let content_length = parse_content_length_headers(headers)?;
    let has_chunked = parse_transfer_encoding_headers(headers)?;
    if has_chunked && content_length.is_some() {
        return Err(ParseError::ConflictingBodyFraming);
    }
    if has_chunked {
        return Ok(BodyFraming::Chunked);
    }
    if let Some(len) = content_length {
        return Ok(BodyFraming::ContentLength(len));
    }
    Ok(BodyFraming::UntilEof)
}

fn response_signals_close(version: &str, headers: &[HttpHeader]) -> bool {
    let mut saw_keep_alive = false;
    for h in headers {
        if h.name.eq_ignore_ascii_case("connection")
            || h.name.eq_ignore_ascii_case("proxy-connection")
        {
            for tok in h.value.split(',') {
                let t = tok.trim();
                if t.eq_ignore_ascii_case("close") {
                    return true;
                }
                if t.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        }
    }
    version == "HTTP/1.0" && !saw_keep_alive
}

/// Strips RFC 9110 hop-by-hop headers (plus any headers named in `Connection`) and client
/// `Proxy-Authorization` so credentials are never leaked downstream or across proxies.
#[must_use]
pub fn strip_hop_by_hop_headers(headers: &[HttpHeader]) -> Vec<HttpHeader> {
    let mut connection_tokens: Vec<String> = Vec::new();
    for h in headers {
        if h.name.eq_ignore_ascii_case("connection") {
            for tok in h.value.split(',') {
                let trimmed = tok.trim();
                if !trimmed.is_empty() {
                    connection_tokens.push(trimmed.to_ascii_lowercase());
                }
            }
        }
    }

    headers
        .iter()
        .filter(|h| {
            let lower = h.name.to_ascii_lowercase();
            let is_fixed_hop = matches!(
                lower.as_str(),
                "connection"
                    | "proxy-connection"
                    | "proxy-authorization"
                    | "proxy-authenticate"
                    | "keep-alive"
                    | "te"
                    | "trailer"
                    | "upgrade"
            );
            !is_fixed_hop && !connection_tokens.iter().any(|t| t == &lower)
        })
        .cloned()
        .collect()
}

/// Inspects `Proxy-Authenticate` headers on a `407` response for a `Negotiate` challenge.
///
/// Correctly handles both separate headers (`Proxy-Authenticate: Negotiate` +
/// `Proxy-Authenticate: NTLM`) and comma-separated lists (`Negotiate, NTLM, Basic`).
pub fn extract_negotiate_challenge(
    headers: &[HttpHeader],
) -> Result<NegotiateChallenge, ParseError> {
    let mut found_bare = false;
    for h in headers {
        if !h.name.eq_ignore_ascii_case("proxy-authenticate") {
            continue;
        }
        for segment in h.value.split(',') {
            let trimmed = segment.trim();
            if trimmed.eq_ignore_ascii_case("negotiate") {
                found_bare = true;
                continue;
            }
            if let Some(rest) = trimmed
                .get(..9)
                .filter(|p| p.eq_ignore_ascii_case("negotiate"))
                .and_then(|_| trimmed.get(9..))
                && (rest.starts_with(' ') || rest.starts_with('\t'))
            {
                let token_b64 = rest.trim();
                if token_b64.is_empty() {
                    found_bare = true;
                } else {
                    let decoded = base64::decode(token_b64)?;
                    return Ok(NegotiateChallenge::OfferedWithToken(decoded));
                }
            }
        }
    }
    if found_bare {
        Ok(NegotiateChallenge::OfferedBare)
    } else {
        Ok(NegotiateChallenge::NotOffered)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{
        BodyFraming, HttpHeader, HttpMethod, NegotiateChallenge, RequestTarget,
        extract_negotiate_challenge, parse_request_head, parse_response_head, read_head,
        strip_hop_by_hop_headers,
    };
    use crate::error::ParseError;

    #[test]
    fn read_head_preserves_leftover_bytes_and_enforces_limit() {
        let mut input = Cursor::new(
            b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\nTLS_CLIENT_HELLO"
                .to_vec(),
        );
        let read = read_head(&mut input, 1024).expect("head read");
        assert!(read.head.ends_with(b"\r\n\r\n"));
        assert_eq!(read.leftover, b"TLS_CLIENT_HELLO");

        let mut oversized = Cursor::new(vec![b'A'; 128]);
        assert_eq!(
            read_head(&mut oversized, 64),
            Err(ParseError::HeadersTooLarge { limit: 64 })
        );
    }

    #[test]
    fn parses_connect_and_plain_http_requests() {
        let req = parse_request_head(
            b"CONNECT ghcr.io:443 HTTP/1.1\r\nHost: ghcr.io:443\r\nProxy-Connection: Keep-Alive\r\n\r\n",
        )
        .expect("valid CONNECT");
        assert_eq!(req.method, HttpMethod::Connect);
        assert_eq!(
            req.target,
            RequestTarget::Connect {
                host: "ghcr.io".to_owned(),
                port: 443
            }
        );
        assert_eq!(req.target.pac_url(), "https://ghcr.io/");
        assert_eq!(req.framing, BodyFraming::None);

        let plain = parse_request_head(
            b"GET http://archive.ubuntu.com/ubuntu/dists/noble/InRelease?foo=1 HTTP/1.1\r\nHost: archive.ubuntu.com\r\n\r\n",
        )
        .expect("valid plain HTTP");
        assert_eq!(plain.method, HttpMethod::Get);
        assert_eq!(plain.target.host(), "archive.ubuntu.com");
        assert_eq!(plain.target.port(), 80);
        assert_eq!(
            plain.target.pac_url(),
            "http://archive.ubuntu.com/ubuntu/dists/noble/InRelease?foo=1"
        );
    }

    #[test]
    fn rejects_request_smuggling_and_malformed_headers() {
        // Conflicting Content-Length + Transfer-Encoding
        let both = b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            parse_request_head(both),
            Err(ParseError::ConflictingBodyFraming)
        );

        // Dual different Content-Length
        let dual_cl = b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n";
        assert_eq!(
            parse_request_head(dual_cl),
            Err(ParseError::ConflictingBodyFraming)
        );

        // obs-fold continuation
        let obs_fold =
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Test: a\r\n b\r\n\r\n";
        assert_eq!(
            parse_request_head(obs_fold),
            Err(ParseError::MalformedHeaderLine)
        );

        // Unsupported Transfer-Encoding
        let bad_te = b"POST http://example.com/a HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
        assert_eq!(
            parse_request_head(bad_te),
            Err(ParseError::UnsupportedTransferEncoding)
        );
    }

    #[test]
    fn strips_hop_by_hop_and_connection_named_headers() {
        let headers = vec![
            HttpHeader {
                name: "Host".to_owned(),
                value: "example.com".to_owned(),
            },
            HttpHeader {
                name: "Connection".to_owned(),
                value: "keep-alive, X-Custom-Hop".to_owned(),
            },
            HttpHeader {
                name: "X-Custom-Hop".to_owned(),
                value: "drop-me".to_owned(),
            },
            HttpHeader {
                name: "Proxy-Authorization".to_owned(),
                value: "Basic dXNlcjpwYXNz".to_owned(),
            },
            HttpHeader {
                name: "User-Agent".to_owned(),
                value: "curl/8.22".to_owned(),
            },
        ];
        let cleaned = strip_hop_by_hop_headers(&headers);
        assert_eq!(cleaned.len(), 2);
        assert_eq!(cleaned[0].name, "Host");
        assert_eq!(cleaned[1].name, "User-Agent");
    }

    #[test]
    fn extracts_negotiate_challenge_and_rejects_ntlm_only() {
        let resp = parse_response_head(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
            HttpMethod::Connect,
            true,
        )
        .expect("valid 407");
        assert_eq!(resp.status, 407);
        assert_eq!(
            extract_negotiate_challenge(&resp.headers).expect("challenge parse"),
            NegotiateChallenge::OfferedBare
        );

        let ntlm_only = vec![HttpHeader {
            name: "Proxy-Authenticate".to_owned(),
            value: "NTLM, Basic realm=\"corp\"".to_owned(),
        }];
        assert_eq!(
            extract_negotiate_challenge(&ntlm_only).expect("challenge parse"),
            NegotiateChallenge::NotOffered
        );

        let continuation = vec![HttpHeader {
            name: "Proxy-Authenticate".to_owned(),
            value: "Negotiate Zm9vYmFy".to_owned(),
        }];
        assert_eq!(
            extract_negotiate_challenge(&continuation).expect("challenge parse"),
            NegotiateChallenge::OfferedWithToken(b"foobar".to_vec())
        );
    }
}
