// SPDX-License-Identifier: Apache-2.0

//! Platform abstraction traits isolating Windows Win32 FFI from the safe core engine.

use pacgate_secret::SecretBytes;

use crate::error::{AuthError, DnsError, PacError, PolicyError};
use crate::policy::HklmPolicyOverrides;

/// One ordered upstream routing hop returned by PAC or static proxy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyHop {
    /// Connect directly to the destination origin without `Proxy-Authorization`.
    Direct,
    /// Connect via an upstream HTTP/HTTPS forward proxy.
    HttpProxy { host: String, port: u16 },
}

/// Source that produced a [`PacResolution`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacSource {
    PacScript,
    StaticProxy,
    StaticBypassDirect,
    NoProxyConfigured,
}

/// Result of resolving upstream hops for a target URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacResolution {
    pub hops: Vec<ProxyHop>,
    pub source: PacSource,
}

/// Snapshot of the interactive user's current WinINet / IE proxy configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IeProxySnapshot {
    pub auto_detect: bool,
    pub auto_config_url: Option<String>,
    pub static_proxy: Option<String>,
    pub static_bypass: Option<String>,
}

/// Resolves live Windows PAC / proxy settings per destination URL (`winhttp.dll`).
pub trait PacResolver: Send + Sync {
    /// Evaluates the live proxy route for `target_url`.
    ///
    /// When `force_refresh` is `true`, implementations refresh cached IE/WinHTTP session
    /// state (debounced) so Ethernet/VPN transitions take effect without restarting.
    fn resolve(&self, target_url: &str, force_refresh: bool) -> Result<PacResolution, PacError>;

    /// Reads the current user's raw WinINet / IE proxy configuration for diagnostics.
    fn describe_config(&self) -> Result<IeProxySnapshot, PacError>;
}

/// Performs single-step forward-only DNS `CNAME` lookup (`dnsapi.dll`).
///
/// Implementations must NEVER perform reverse PTR lookups.
pub trait CnameResolver: Send + Sync {
    /// Queries a single forward `CNAME` record for `host`.
    ///
    /// Returns `Ok(None)` when `host` has no `CNAME` record (already canonical).
    fn resolve_cname_step(&self, host: &str) -> Result<Option<String>, DnsError>;
}

/// Security Support Provider selection for Windows SSPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthPackage {
    /// Default runtime mode: Microsoft `Negotiate` SSP with `PackageList = "!ntlm"`.
    NegotiateKerberosOnly,
    /// Diagnostic-only probe (`--diagnose`): direct `Kerberos` SSP.
    RawKerberos,
}

/// Output of one `InitializeSecurityContextW` step.
#[derive(Debug)]
pub struct AuthStep {
    /// Raw opaque SPNEGO / Kerberos token bytes (volatile-zeroized on drop).
    pub token: SecretBytes,
    /// `true` when SSPI returned `SEC_I_CONTINUE_NEEDED` and expects a server token.
    pub continue_needed: bool,
}

/// Stateful per-connection outbound SSPI security context.
pub trait AuthSession: Send {
    /// Generates the next outbound authentication token, optionally feeding a decoded
    /// server `Proxy-Authenticate: Negotiate <token>` continuation challenge.
    fn next_token(&mut self, server_challenge: Option<&[u8]>) -> Result<AuthStep, AuthError>;
}

/// Factory creating Kerberos-only outbound SSPI sessions (`secur32.dll`).
pub trait KerberosAuth: Send + Sync {
    /// Starts a new outbound SSPI authentication context targeting `spn` (e.g. `HTTP/host`).
    fn begin_session(
        &self,
        spn: &str,
        package: AuthPackage,
    ) -> Result<Box<dyn AuthSession>, AuthError>;
}

/// Reads optional centrally administered GPO policy (`HKLM\SOFTWARE\Policies\pacgate`).
pub trait PolicyStore: Send + Sync {
    /// Loads policy overrides if the HKLM policy key exists, or `Ok(None)` if absent.
    fn load_hklm_policy(&self) -> Result<Option<HklmPolicyOverrides>, PolicyError>;
}

/// Establishes outbound TCP connections (abstracted so integration tests can route synthetic
/// corporate hostnames and literal IPs to loopback mocks without mutating `/etc/hosts`).
pub trait Dialer: Send + Sync {
    /// Connects to an upstream proxy host:port (loopback proxies are allowed for tests/local hops).
    fn connect(
        &self,
        host: &str,
        port: u16,
        timeout: std::time::Duration,
    ) -> std::io::Result<std::net::TcpStream>;

    /// Connects directly to an origin destination (`DIRECT` hop). Production implementations
    /// validate every resolved IP address against [`crate::proxy_pin::is_forbidden_ip`].
    fn connect_direct(
        &self,
        host: &str,
        port: u16,
        timeout: std::time::Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        self.connect(host, port, timeout)
    }
}

/// Production TCP dialer using standard OS socket resolution and bounded connect timeout.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDialer;

impl SystemDialer {
    fn connect_inner(
        host: &str,
        port: u16,
        timeout: std::time::Duration,
        forbid_loopback: bool,
    ) -> std::io::Result<std::net::TcpStream> {
        use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
        use std::time::Instant;

        let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("no resolved addresses for {host}:{port}"),
            ));
        }
        if forbid_loopback {
            for addr in &addrs {
                if crate::proxy_pin::is_forbidden_ip(addr.ip()) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "DIRECT target '{host}' resolved to forbidden loopback/unspecified address {}",
                            addr.ip()
                        ),
                    ));
                }
            }
        }
        let deadline = Instant::now() + timeout;
        let mut last_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout");
        for addr in addrs {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match TcpStream::connect_timeout(&addr, remaining) {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }
}

impl Dialer for SystemDialer {
    fn connect(
        &self,
        host: &str,
        port: u16,
        timeout: std::time::Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        Self::connect_inner(host, port, timeout, false)
    }

    fn connect_direct(
        &self,
        host: &str,
        port: u16,
        timeout: std::time::Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        Self::connect_inner(host, port, timeout, true)
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::time::Duration;

    use super::{Dialer, SystemDialer};

    #[test]
    fn system_dialer_connect_direct_blocks_resolved_loopback_addresses() {
        let err = SystemDialer
            .connect_direct("127.0.0.1", 80, Duration::from_millis(200))
            .expect_err("loopback DIRECT must be denied");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        let err2 = SystemDialer
            .connect_direct("localhost", 80, Duration::from_millis(200))
            .expect_err("localhost DIRECT must be denied");
        assert_eq!(err2.kind(), ErrorKind::PermissionDenied);
    }
}
