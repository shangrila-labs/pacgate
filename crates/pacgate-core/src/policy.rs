// SPDX-License-Identifier: Apache-2.0

//! Generic runtime configuration and GPO policy resolution (`HKLM\SOFTWARE\Policies\pacgate`).

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::error::PolicyError;
use crate::log::LogLevel;
use crate::proxy_pin::ProxyPinRule;

/// Default local loopback port.
pub const DEFAULT_LISTEN_PORT: u16 = 3128;
/// Default maximum concurrent client connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
/// Default maximum HTTP request/response header block size (64 KiB, accommodating large Kerberos PACs).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 65_536;
/// Maximum plain-HTTP body buffered on an uncached first-contact proxy to allow cold 407 replay.
pub const DEFAULT_MAX_COLD_REPLAY_BODY_BYTES: usize = 65_536;
/// Default maximum forward DNS CNAME chain length.
pub const DEFAULT_CNAME_MAX_HOPS: usize = 8;
/// Default maximum cached entries in CNAME and auth-requirement caches.
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 256;

/// Policy governing behavior when the configured PAC script cannot be reached (e.g. off-VPN).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffVpnPolicy {
    /// Strict ANSSI default: return `503 Service Unavailable` (`X-Proxy-Error: pac-unreachable`).
    FailClosed,
    /// Opt-in Edge-parity mode: fall back to `DIRECT` (subject to endpoint firewall/SEP).
    Direct,
}

impl OffVpnPolicy {
    /// Parses `"fail-closed"` or `"direct"` (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fail-closed" | "fail_closed" | "failclosed" => Ok(Self::FailClosed),
            "direct" => Ok(Self::Direct),
            _ => Err(PolicyError::InvalidConfigValue {
                field: "OffVpnPolicy",
                detail: format!("expected 'fail-closed' or 'direct', got '{raw}'"),
            }),
        }
    }

    /// Canonical display value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailClosed => "fail-closed",
            Self::Direct => "direct",
        }
    }
}

/// Default `User-Agent` value sent upstream when `UserAgentMode::Curl` is enabled.
pub const DEFAULT_CURL_USER_AGENT: &str = "curl/8.14.1";

/// Controls how `pacgate` sets the `User-Agent` header on requests sent to an upstream proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserAgentMode {
    /// Forward the client's `User-Agent` header verbatim (default).
    #[default]
    Forward,
    /// Send a fixed `curl` `User-Agent` header instead of forwarding the client's value.
    Curl,
}

impl UserAgentMode {
    /// Parses `"forward"` or `"curl"` (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "forward" => Ok(Self::Forward),
            "curl" => Ok(Self::Curl),
            _ => Err(PolicyError::InvalidConfigValue {
                field: "UserAgentMode",
                detail: format!("expected 'forward' or 'curl', got '{raw}'"),
            }),
        }
    }

    /// Canonical display value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Curl => "curl",
        }
    }
}

/// Complete validated runtime configuration for `pacgate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Always loopback (`127.0.0.1`); validated on resolution and bind.
    pub bind_addr: IpAddr,
    /// TCP port on loopback (default `3128`).
    pub port: u16,
    /// Optional upstream proxy pinning rules (DNS suffixes and/or IP/CIDR).
    /// Empty by default: follow the live Windows PAC verbatim with zero hardcoded org rules.
    pub allowed_proxies: Vec<ProxyPinRule>,
    /// Allowed destination ports for HTTP `CONNECT` tunnels.
    pub allowed_connect_ports: Vec<u16>,
    /// Off-VPN / unreachable PAC behavior (default: `FailClosed`).
    pub off_vpn_policy: OffVpnPolicy,
    /// Whether WinHTTP WPAD auto-detection is honored (default: `false` per ANSSI-PA-066 R31).
    pub wpad_enabled: bool,
    /// How `User-Agent` is set on requests sent to an upstream proxy (default: `Forward`).
    pub user_agent_mode: UserAgentMode,
    /// Maximum active client connections before rejecting with `503`.
    pub max_connections: usize,
    /// Maximum HTTP request/response header block size in bytes.
    pub max_header_bytes: usize,
    /// Maximum plain-HTTP request body buffered on cold first-contact 407 replay.
    pub max_cold_replay_body_bytes: usize,
    /// Client HTTP request-head read timeout.
    pub header_read_timeout: Duration,
    /// Upstream TCP connect timeout.
    pub upstream_connect_timeout: Duration,
    /// Upstream HTTP/CONNECT handshake timeout.
    pub handshake_timeout: Duration,
    /// Bidirectional idle tunnel timeout.
    pub idle_tunnel_timeout: Duration,
    /// Forward DNS CNAME cache TTL.
    pub cname_cache_ttl: Duration,
    /// Maximum forward CNAME hops before failing.
    pub cname_max_hops: usize,
    /// Maximum entries in in-memory CNAME and Kerberos auth-requirement caches.
    pub cache_max_entries: usize,
    /// Logging verbosity.
    pub log_level: LogLevel,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: DEFAULT_LISTEN_PORT,
            allowed_proxies: Vec::new(),
            allowed_connect_ports: vec![443, 80, 8080, 8443],
            off_vpn_policy: OffVpnPolicy::FailClosed,
            wpad_enabled: false,
            user_agent_mode: UserAgentMode::Forward,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_cold_replay_body_bytes: DEFAULT_MAX_COLD_REPLAY_BODY_BYTES,
            header_read_timeout: Duration::from_secs(30),
            upstream_connect_timeout: Duration::from_secs(15),
            handshake_timeout: Duration::from_secs(30),
            idle_tunnel_timeout: Duration::from_secs(600),
            cname_cache_ttl: Duration::from_secs(60),
            cname_max_hops: DEFAULT_CNAME_MAX_HOPS,
            cache_max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            log_level: LogLevel::Info,
        }
    }
}

impl ProxyConfig {
    /// Validates core security invariants on the resolved configuration.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if !self.bind_addr.is_loopback() {
            return Err(PolicyError::NonLoopbackBind(self.bind_addr.to_string()));
        }
        if self.port == 0 {
            return Err(PolicyError::InvalidPort(0));
        }
        if self.max_connections == 0 {
            return Err(PolicyError::InvalidConfigValue {
                field: "MaxConnections",
                detail: "must be >= 1".to_owned(),
            });
        }
        if self.allowed_connect_ports.is_empty() || self.allowed_connect_ports.contains(&0) {
            return Err(PolicyError::InvalidConfigValue {
                field: "AllowedConnectPorts",
                detail: "must contain at least one non-zero port".to_owned(),
            });
        }
        if self.idle_tunnel_timeout.is_zero() {
            return Err(PolicyError::InvalidConfigValue {
                field: "IdleTimeoutSecs",
                detail: "must be >= 1 second".to_owned(),
            });
        }
        Ok(())
    }
}

/// Optional centrally administered overrides loaded from `HKLM\SOFTWARE\Policies\pacgate`.
///
/// Any field set to `Some(...)` is locked against user CLI modification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HklmPolicyOverrides {
    pub listen_port: Option<u16>,
    pub off_vpn_policy: Option<OffVpnPolicy>,
    pub allowed_proxies: Option<Vec<ProxyPinRule>>,
    pub allowed_connect_ports: Option<Vec<u16>>,
    pub wpad_enabled: Option<bool>,
    pub max_connections: Option<usize>,
    pub idle_timeout_secs: Option<u64>,
    pub log_level: Option<LogLevel>,
}

/// Optional user-supplied CLI overrides (permitted only for fields not locked by HKLM).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOverrides {
    pub listen_port: Option<u16>,
    pub allow_direct_off_vpn: bool,
    pub allowed_proxies: Option<Vec<ProxyPinRule>>,
    pub user_agent_mode: Option<UserAgentMode>,
    pub log_level: Option<LogLevel>,
}

/// Tracks which policy settings are locked by `HKLM\SOFTWARE\Policies\pacgate`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockedFields {
    pub listen_port: bool,
    pub off_vpn_policy: bool,
    pub allowed_proxies: bool,
    pub allowed_connect_ports: bool,
    pub wpad_enabled: bool,
    pub max_connections: bool,
    pub idle_timeout_secs: bool,
    pub log_level: bool,
}

impl LockedFields {
    /// Returns names of all policy fields currently locked by HKLM.
    #[must_use]
    pub fn locked_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.listen_port {
            names.push("ListenPort");
        }
        if self.off_vpn_policy {
            names.push("OffVpnPolicy");
        }
        if self.allowed_proxies {
            names.push("AllowedProxies");
        }
        if self.allowed_connect_ports {
            names.push("AllowedConnectPorts");
        }
        if self.wpad_enabled {
            names.push("WpadEnabled");
        }
        if self.max_connections {
            names.push("MaxConnections");
        }
        if self.idle_timeout_secs {
            names.push("IdleTimeoutSecs");
        }
        if self.log_level {
            names.push("LogLevel");
        }
        names
    }
}

/// Output of merging defaults, HKLM policy, and CLI flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPolicy {
    pub config: ProxyConfig,
    pub locked: LockedFields,
}

/// Resolves effective runtime configuration with strict GPO precedence (`HKLM > CLI > defaults`).
///
/// Attempting to override any HKLM-locked field from the CLI fails fast with
/// [`PolicyError::LockedByPolicy`].
pub fn resolve_policy(
    hklm: Option<HklmPolicyOverrides>,
    cli: CliOverrides,
) -> Result<ResolvedPolicy, PolicyError> {
    let mut config = ProxyConfig::default();
    let mut locked = LockedFields::default();

    if let Some(policy) = hklm {
        if let Some(port) = policy.listen_port {
            config.port = port;
            locked.listen_port = true;
        }
        if let Some(off_vpn) = policy.off_vpn_policy {
            config.off_vpn_policy = off_vpn;
            locked.off_vpn_policy = true;
        }
        if let Some(pins) = policy.allowed_proxies {
            config.allowed_proxies = pins;
            locked.allowed_proxies = true;
        }
        if let Some(ports) = policy.allowed_connect_ports {
            config.allowed_connect_ports = ports;
            locked.allowed_connect_ports = true;
        }
        if let Some(wpad) = policy.wpad_enabled {
            config.wpad_enabled = wpad;
            locked.wpad_enabled = true;
        }
        if let Some(max_conn) = policy.max_connections {
            config.max_connections = max_conn;
            locked.max_connections = true;
        }
        if let Some(secs) = policy.idle_timeout_secs {
            config.idle_tunnel_timeout = Duration::from_secs(secs);
            locked.idle_timeout_secs = true;
        }
        if let Some(level) = policy.log_level {
            config.log_level = level;
            locked.log_level = true;
        }
    }

    if let Some(port) = cli.listen_port {
        if locked.listen_port && port != config.port {
            return Err(PolicyError::LockedByPolicy {
                field: "ListenPort",
            });
        }
        config.port = port;
    }

    if cli.allow_direct_off_vpn {
        if locked.off_vpn_policy && config.off_vpn_policy != OffVpnPolicy::Direct {
            return Err(PolicyError::LockedByPolicy {
                field: "OffVpnPolicy",
            });
        }
        config.off_vpn_policy = OffVpnPolicy::Direct;
    }

    if let Some(pins) = cli.allowed_proxies {
        if locked.allowed_proxies {
            return Err(PolicyError::LockedByPolicy {
                field: "AllowedProxies",
            });
        }
        config.allowed_proxies = pins;
    }

    if let Some(mode) = cli.user_agent_mode {
        config.user_agent_mode = mode;
    }

    if let Some(level) = cli.log_level {
        if locked.log_level && level != config.log_level {
            return Err(PolicyError::LockedByPolicy { field: "LogLevel" });
        }
        config.log_level = level;
    }

    config.validate()?;
    Ok(ResolvedPolicy { config, locked })
}

/// Parses a comma-separated list of non-zero TCP ports (e.g. `"443,80,8080,8443"`).
pub fn parse_port_list(raw: &str) -> Result<Vec<u16>, PolicyError> {
    let mut ports = Vec::new();
    for item in raw.split([',', ';']) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let port = trimmed
            .parse::<u16>()
            .map_err(|_| PolicyError::InvalidConfigValue {
                field: "AllowedConnectPorts",
                detail: format!("invalid port '{trimmed}'"),
            })?;
        if port == 0 {
            return Err(PolicyError::InvalidPort(0));
        }
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    if ports.is_empty() {
        return Err(PolicyError::InvalidConfigValue {
            field: "AllowedConnectPorts",
            detail: "port list cannot be empty".to_owned(),
        });
    }
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{
        CliOverrides, DEFAULT_CURL_USER_AGENT, HklmPolicyOverrides, OffVpnPolicy, ProxyConfig,
        UserAgentMode, parse_port_list, resolve_policy,
    };
    use crate::error::PolicyError;
    use crate::proxy_pin::parse_proxy_pin_list;

    #[test]
    fn defaults_are_generic_loopback_and_fail_closed() {
        let resolved = resolve_policy(None, CliOverrides::default()).expect("default policy valid");
        assert_eq!(resolved.config.bind_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(resolved.config.port, 3128);
        assert!(resolved.config.allowed_proxies.is_empty());
        assert_eq!(resolved.config.off_vpn_policy, OffVpnPolicy::FailClosed);
        assert!(!resolved.config.wpad_enabled);
        assert_eq!(resolved.config.user_agent_mode, UserAgentMode::Forward);
        assert!(resolved.locked.locked_names().is_empty());
    }

    #[test]
    fn user_agent_mode_parses_and_applies_cli_override() {
        assert_eq!(
            UserAgentMode::parse("forward").expect("forward"),
            UserAgentMode::Forward
        );
        assert_eq!(
            UserAgentMode::parse("CURL").expect("curl"),
            UserAgentMode::Curl
        );
        assert!(UserAgentMode::parse("edge").is_err());
        assert!(DEFAULT_CURL_USER_AGENT.starts_with("curl/"));

        let resolved = resolve_policy(
            None,
            CliOverrides {
                user_agent_mode: Some(UserAgentMode::Curl),
                ..CliOverrides::default()
            },
        )
        .expect("curl user agent override valid");
        assert_eq!(resolved.config.user_agent_mode, UserAgentMode::Curl);
    }

    #[test]
    fn cli_allow_direct_off_vpn_works_when_unlocked_and_fails_when_hklm_locked() {
        let unlocked = resolve_policy(
            None,
            CliOverrides {
                allow_direct_off_vpn: true,
                ..CliOverrides::default()
            },
        )
        .expect("pilot override allowed when HKLM absent");
        assert_eq!(unlocked.config.off_vpn_policy, OffVpnPolicy::Direct);

        let locked_err = resolve_policy(
            Some(HklmPolicyOverrides {
                off_vpn_policy: Some(OffVpnPolicy::FailClosed),
                ..HklmPolicyOverrides::default()
            }),
            CliOverrides {
                allow_direct_off_vpn: true,
                ..CliOverrides::default()
            },
        )
        .expect_err("HKLM FailClosed must reject CLI override");
        assert_eq!(
            locked_err,
            PolicyError::LockedByPolicy {
                field: "OffVpnPolicy"
            }
        );
    }

    #[test]
    fn hklm_allowed_proxies_locks_cli_pinning() {
        let hklm_pins = parse_proxy_pin_list(".alize, 161.48.0.0/16").expect("valid pins");
        let cli_pins = parse_proxy_pin_list(".other.example").expect("valid pins");

        let err = resolve_policy(
            Some(HklmPolicyOverrides {
                allowed_proxies: Some(hklm_pins),
                ..HklmPolicyOverrides::default()
            }),
            CliOverrides {
                allowed_proxies: Some(cli_pins),
                ..CliOverrides::default()
            },
        )
        .expect_err("HKLM AllowedProxies must block CLI override");
        assert_eq!(
            err,
            PolicyError::LockedByPolicy {
                field: "AllowedProxies"
            }
        );
    }

    #[test]
    fn non_loopback_bind_is_rejected() {
        let cfg = ProxyConfig {
            bind_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            ..ProxyConfig::default()
        };
        assert!(matches!(
            cfg.validate(),
            Err(PolicyError::NonLoopbackBind(_))
        ));
    }

    #[test]
    fn parse_port_list_deduplicates_and_rejects_zero() {
        assert_eq!(
            parse_port_list("443, 80, 443, 8443").expect("valid ports"),
            vec![443, 80, 8443]
        );
        assert!(parse_port_list("443, 0").is_err());
        assert!(parse_port_list("").is_err());
    }
}
