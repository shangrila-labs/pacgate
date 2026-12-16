// SPDX-License-Identifier: Apache-2.0

//! Typed error definitions for `pacgate-core` (ANSSI-PA-074 R12).

use std::fmt;

/// Top-level error type returned by `pacgate-core` operations.
#[derive(Debug)]
pub enum PacgateError {
    Policy(PolicyError),
    Parse(ParseError),
    Pac(PacError),
    Dns(DnsError),
    Auth(AuthError),
    Setup(SetupError),
    Io(std::io::Error),
}

impl fmt::Display for PacgateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(err) => write!(f, "policy error: {err}"),
            Self::Parse(err) => write!(f, "http parse error: {err}"),
            Self::Pac(err) => write!(f, "pac resolution error: {err}"),
            Self::Dns(err) => write!(f, "dns canonicalization error: {err}"),
            Self::Auth(err) => write!(f, "kerberos auth error: {err}"),
            Self::Setup(err) => write!(f, "setup error: {err}"),
            Self::Io(err) => write!(f, "i/o error: {err}"),
        }
    }
}

impl std::error::Error for PacgateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(err) => Some(err),
            Self::Parse(err) => Some(err),
            Self::Pac(err) => Some(err),
            Self::Dns(err) => Some(err),
            Self::Auth(err) => Some(err),
            Self::Setup(err) => Some(err),
            Self::Io(err) => Some(err),
        }
    }
}

impl From<PolicyError> for PacgateError {
    fn from(value: PolicyError) -> Self {
        Self::Policy(value)
    }
}

impl From<ParseError> for PacgateError {
    fn from(value: ParseError) -> Self {
        Self::Parse(value)
    }
}

impl From<PacError> for PacgateError {
    fn from(value: PacError) -> Self {
        Self::Pac(value)
    }
}

impl From<DnsError> for PacgateError {
    fn from(value: DnsError) -> Self {
        Self::Dns(value)
    }
}

impl From<AuthError> for PacgateError {
    fn from(value: AuthError) -> Self {
        Self::Auth(value)
    }
}

impl From<SetupError> for PacgateError {
    fn from(value: SetupError) -> Self {
        Self::Setup(value)
    }
}

impl From<std::io::Error> for PacgateError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// Configuration and GPO policy validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    NonLoopbackBind(String),
    InvalidPort(u16),
    InvalidProxyPinRule(String),
    InvalidConfigValue { field: &'static str, detail: String },
    LockedByPolicy { field: &'static str },
    PolicyStoreFailure(String),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackBind(addr) => {
                write!(
                    f,
                    "bind address '{addr}' is not loopback (127.0.0.1 required)"
                )
            }
            Self::InvalidPort(port) => write!(f, "invalid port {port} (must be 1..=65535)"),
            Self::InvalidProxyPinRule(rule) => {
                write!(
                    f,
                    "invalid allowed_proxies rule '{rule}' (expected DNS suffix or IP/CIDR)"
                )
            }
            Self::InvalidConfigValue { field, detail } => {
                write!(f, "invalid policy value for '{field}': {detail}")
            }
            Self::LockedByPolicy { field } => {
                write!(
                    f,
                    "CLI override rejected: '{field}' is locked by HKLM\\SOFTWARE\\Policies\\pacgate"
                )
            }
            Self::PolicyStoreFailure(msg) => write!(f, "failed to read system policy: {msg}"),
        }
    }
}

impl std::error::Error for PolicyError {}

/// HTTP/1.1 framing, request/response parsing, and Base64 decoding errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    UnexpectedEof,
    HeadersTooLarge { limit: usize },
    MalformedStartLine,
    UnsupportedMethod(String),
    UnsupportedHttpVersion(String),
    InvalidTargetAuthority,
    InvalidAbsoluteUri,
    MalformedHeaderLine,
    InvalidHeaderName,
    InvalidHeaderValue,
    ConflictingBodyFraming,
    UnsupportedTransferEncoding,
    InvalidContentLength,
    InvalidStatusCode,
    InvalidBase64,
    Io(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => f.write_str("unexpected end of stream while reading HTTP head"),
            Self::HeadersTooLarge { limit } => {
                write!(f, "HTTP header block exceeds maximum size ({limit} bytes)")
            }
            Self::MalformedStartLine => f.write_str("malformed HTTP start line"),
            Self::UnsupportedMethod(m) => write!(f, "unsupported HTTP method '{m}'"),
            Self::UnsupportedHttpVersion(v) => write!(f, "unsupported HTTP version '{v}'"),
            Self::InvalidTargetAuthority => f.write_str("invalid CONNECT target authority"),
            Self::InvalidAbsoluteUri => f.write_str("invalid plain-HTTP absolute URI"),
            Self::MalformedHeaderLine => f.write_str("malformed HTTP header line"),
            Self::InvalidHeaderName => f.write_str("invalid HTTP header name"),
            Self::InvalidHeaderValue => f.write_str("invalid HTTP header value"),
            Self::ConflictingBodyFraming => {
                f.write_str("conflicting Content-Length / Transfer-Encoding framing rejected")
            }
            Self::UnsupportedTransferEncoding => {
                f.write_str("unsupported Transfer-Encoding (only single 'chunked' allowed)")
            }
            Self::InvalidContentLength => f.write_str("invalid Content-Length value"),
            Self::InvalidStatusCode => f.write_str("invalid HTTP response status code"),
            Self::InvalidBase64 => f.write_str("invalid Base64 token encoding"),
            Self::Io(msg) => write!(f, "I/O error reading HTTP head: {msg}"),
        }
    }
}

impl std::error::Error for ParseError {}

/// PAC resolution and proxy-list parsing errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacError {
    Unreachable { code: u32, detail: String },
    ScriptError { code: u32, detail: String },
    UnsupportedProxyScheme(String),
    InvalidProxyEntry(String),
    PlatformFailure { code: u32, detail: String },
}

impl fmt::Display for PacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable { code, detail } => {
                write!(f, "PAC unreachable (code {code}): {detail}")
            }
            Self::ScriptError { code, detail } => {
                write!(f, "PAC script evaluation error (code {code}): {detail}")
            }
            Self::UnsupportedProxyScheme(scheme) => {
                write!(
                    f,
                    "unsupported proxy scheme '{scheme}' (SOCKS is not supported)"
                )
            }
            Self::InvalidProxyEntry(entry) => write!(f, "invalid PAC proxy entry '{entry}'"),
            Self::PlatformFailure { code, detail } => {
                write!(f, "WinHTTP failure (code {code}): {detail}")
            }
        }
    }
}

impl std::error::Error for PacError {}

/// Forward-only DNS CNAME canonicalization errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    LoopDetected {
        host: String,
    },
    MaxHopsExceeded {
        host: String,
        max_hops: usize,
    },
    InvalidHostname(String),
    QueryFailed {
        host: String,
        code: u32,
        detail: String,
    },
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LoopDetected { host } => write!(f, "DNS CNAME loop detected for '{host}'"),
            Self::MaxHopsExceeded { host, max_hops } => {
                write!(f, "DNS CNAME chain for '{host}' exceeded {max_hops} hops")
            }
            Self::InvalidHostname(host) => write!(f, "invalid DNS hostname '{host}'"),
            Self::QueryFailed { host, code, detail } => {
                write!(
                    f,
                    "DNS CNAME query failed for '{host}' (code {code}): {detail}"
                )
            }
        }
    }
}

impl std::error::Error for DnsError {}

/// Kerberos-only SSPI authentication errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    NoCredentials {
        spn: String,
        code: u32,
    },
    NtlmTokenBlocked,
    EmptyToken,
    NegotiateNotOffered,
    LiteralIpAuthUnsupported {
        ip: String,
    },
    MaxAuthLegsExceeded,
    SspiFailure {
        spn: String,
        code: u32,
        detail: String,
    },
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCredentials { spn, code } => write!(
                f,
                "no Kerberos credentials for SPN '{spn}' (0x{code:08x}); verify ticket with: klist get {spn}"
            ),
            Self::NtlmTokenBlocked => {
                f.write_str("blocked NTLM token (Kerberos-only policy forbids NTLM downgrade)")
            }
            Self::EmptyToken => f.write_str("SSPI produced an empty authentication token"),
            Self::NegotiateNotOffered => {
                f.write_str("upstream 407 did not offer Negotiate (NTLM/Basic refused)")
            }
            Self::LiteralIpAuthUnsupported { ip } => {
                write!(
                    f,
                    "literal IP proxy '{ip}' challenged with 407 (Kerberos SPN requires DNS hostname; NTLM forbidden)"
                )
            }
            Self::MaxAuthLegsExceeded => {
                f.write_str("upstream proxy authentication exceeded maximum continuation legs")
            }
            Self::SspiFailure { spn, code, detail } => {
                write!(f, "SSPI failure for SPN '{spn}' (0x{code:08x}): {detail}")
            }
        }
    }
}

impl std::error::Error for AuthError {}

/// Self-contained installer, uninstaller, and status-check errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupError {
    InvalidInstallDir(String),
    InvalidExecutablePath(String),
    InvalidDistroName(String),
    InvalidPort(u16),
    InvalidNetworkingMode(String),
    ManifestCorrupt(String),
    ManagedBlockCorrupt(String),
    EnvStoreFailure(String),
    TaskSchedulerFailure(String),
    WslFailure(String),
    BinaryInUse(String),
    PortInUse(u16),
    Io(String),
}

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInstallDir(msg) => write!(f, "invalid install directory: {msg}"),
            Self::InvalidExecutablePath(msg) => write!(f, "invalid executable path: {msg}"),
            Self::InvalidDistroName(name) => write!(f, "invalid WSL distro name '{name}'"),
            Self::InvalidPort(port) => write!(f, "invalid proxy port {port} (expected 1..=65535)"),
            Self::InvalidNetworkingMode(mode) => write!(
                f,
                "invalid --wsl-networking-mode '{mode}' (expected auto, consomme, mirrored, or keep)"
            ),
            Self::ManifestCorrupt(msg) => write!(f, "corrupt install manifest: {msg}"),
            Self::ManagedBlockCorrupt(msg) => write!(f, "corrupt managed config block: {msg}"),
            Self::EnvStoreFailure(msg) => write!(f, "user environment store failure: {msg}"),
            Self::TaskSchedulerFailure(msg) => write!(f, "task scheduler failure: {msg}"),
            Self::WslFailure(msg) => write!(f, "WSL configuration failure: {msg}"),
            Self::BinaryInUse(msg) => write!(f, "target binary is currently in use: {msg}"),
            Self::PortInUse(port) => write!(
                f,
                "127.0.0.1:{port} is already in use by another process; stop that process or choose another port with --port <N>"
            ),
            Self::Io(msg) => write!(f, "setup I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SetupError {}

#[cfg(test)]
mod tests {
    use super::{AuthError, DnsError, PacError, PacgateError, ParseError, PolicyError, SetupError};

    fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn all_error_types_satisfy_anssi_r12_bounds() {
        assert_error_bounds::<PacgateError>();
        assert_error_bounds::<PolicyError>();
        assert_error_bounds::<ParseError>();
        assert_error_bounds::<PacError>();
        assert_error_bounds::<DnsError>();
        assert_error_bounds::<AuthError>();
        assert_error_bounds::<SetupError>();
    }

    #[test]
    fn no_credentials_display_includes_klist_remediation() {
        let err = AuthError::NoCredentials {
            spn: "HTTP/http.proxyvip.alize".to_owned(),
            code: 0x8009_030e,
        };
        let msg = err.to_string();
        assert!(msg.contains("klist get HTTP/http.proxyvip.alize"));
        assert!(msg.contains("8009030e"));
    }
}
