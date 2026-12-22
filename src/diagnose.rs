// SPDX-License-Identifier: Apache-2.0

//! Single-shot `--check-url` and `--diagnose` routines.
//!
//! Trait-driven over `pacgate-core` abstractions so diagnostics, CNAME chains, literal-IP
//! detection, optional proxy pinning, and dual-package SSPI probing (`Negotiate !ntlm` +
//! raw `Kerberos`) are fully tested without ever printing raw token bytes.

use std::collections::HashSet;
use std::io::Write;
use std::process::ExitCode;

use pacgate_core::auth_guard::{assert_not_ntlm_token, inspect_token_mechanism};
use pacgate_core::cname_cache::{CanonicalHost, CnameCache};
use pacgate_core::error::{AuthError, PacError};
use pacgate_core::log::redact_url_for_log;
use pacgate_core::policy::{OffVpnPolicy, ResolvedPolicy, UserAgentMode};
use pacgate_core::proxy_pin::{is_proxy_allowed, parse_literal_ip};
use pacgate_core::setup::manifest::InstallManifest;
use pacgate_core::traits::{
    AuthPackage, CnameResolver, KerberosAuth, PacResolver, PacSource, ProxyHop,
};

/// Applies non-locked `port` and `user_agent_mode` values from `install-state.ini` when the
/// user did not explicitly override them on the `--diagnose` command line.
pub fn apply_installed_manifest_defaults(
    resolved: &mut ResolvedPolicy,
    manifest: &InstallManifest,
    cli_port_override: Option<u16>,
    cli_user_agent_override: Option<UserAgentMode>,
) {
    if cli_port_override.is_none() && !resolved.locked.listen_port {
        resolved.config.port = manifest.port;
    }
    if cli_user_agent_override.is_none() {
        resolved.config.user_agent_mode = manifest.user_agent_mode;
    }
}

/// Executes `--check-url <url>` and writes a concise human-readable route report to `out`.
pub fn run_check_url<P, D, W>(
    url: &str,
    resolved: &ResolvedPolicy,
    pac: &P,
    dns: D,
    out: &mut W,
) -> ExitCode
where
    P: PacResolver,
    D: CnameResolver,
    W: Write,
{
    let cfg = &resolved.config;
    let redacted = redact_url_for_log(url);
    let _ = writeln!(out, "URL: {redacted}");

    let cname_cache = CnameCache::new(
        dns,
        cfg.cname_cache_ttl,
        cfg.cname_max_hops,
        cfg.cache_max_entries,
    );

    match pac.resolve(url, false) {
        Ok(res) => {
            let _ = writeln!(out, "Source: {}", pac_source_label(res.source));
            let mut all_ok = true;
            for (idx, hop) in res.hops.iter().enumerate() {
                match hop {
                    ProxyHop::Direct => {
                        let _ = writeln!(out, "  Hop {}: DIRECT", idx.saturating_add(1));
                    }
                    ProxyHop::HttpProxy { host, port } => {
                        let hop_ok =
                            inspect_hop(idx.saturating_add(1), host, *port, cfg, &cname_cache, out);
                        if !hop_ok {
                            all_ok = false;
                        }
                    }
                }
            }
            if all_ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(PacError::Unreachable { code, detail }) => {
            let _ = writeln!(out, "PAC Status: UNREACHABLE (code {code}: {detail})");
            match cfg.off_vpn_policy {
                OffVpnPolicy::FailClosed => {
                    let _ = writeln!(
                        out,
                        "Effective Route: BLOCKED (503 X-Proxy-Error: pac-unreachable; off_vpn_policy=fail-closed)"
                    );
                    ExitCode::FAILURE
                }
                OffVpnPolicy::Direct => {
                    let _ = writeln!(out, "Effective Route: DIRECT (off_vpn_policy=direct)");
                    ExitCode::SUCCESS
                }
            }
        }
        Err(err) => {
            let _ = writeln!(out, "PAC Error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Executes `--diagnose [urls...]` inspecting HKLM locks, WinHTTP IE proxy settings,
/// live PAC routes, forward CNAME chains, optional proxy pinning, and dual-package SSPI
/// (`Negotiate` with `PackageList="!ntlm"` AND raw `Kerberos`) without leaking secrets.
pub fn run_diagnose<P, D, A, W>(
    urls: &[String],
    platform_name: &str,
    resolved: &ResolvedPolicy,
    pac: &P,
    dns: D,
    auth: &A,
    out: &mut W,
) -> ExitCode
where
    P: PacResolver,
    D: CnameResolver,
    A: KerberosAuth,
    W: Write,
{
    let cfg = &resolved.config;
    let locked = resolved.locked.locked_names();

    let _ = writeln!(
        out,
        "=== pacgate {} ({platform_name}) diagnostics ===",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(out, "[Policy & Configuration]");
    let _ = writeln!(out, "  Listen: {}:{}", cfg.bind_addr, cfg.port);
    let _ = writeln!(out, "  Off-VPN Policy: {}", cfg.off_vpn_policy.as_str());
    let _ = writeln!(out, "  WPAD Enabled: {}", cfg.wpad_enabled);
    let _ = writeln!(
        out,
        "  User-Agent Mode: {}",
        match cfg.user_agent_mode {
            pacgate_core::policy::UserAgentMode::Forward => "forward".to_owned(),
            pacgate_core::policy::UserAgentMode::Curl => {
                format!("curl ({})", pacgate_core::policy::DEFAULT_CURL_USER_AGENT)
            }
        }
    );
    let _ = writeln!(
        out,
        "  Allowed CONNECT Ports: {:?}",
        cfg.allowed_connect_ports
    );
    if cfg.allowed_proxies.is_empty() {
        let _ = writeln!(
            out,
            "  Allowed Proxies Pinning: unrestricted (following live Windows PAC verbatim)"
        );
    } else {
        let _ = writeln!(
            out,
            "  Allowed Proxies Pinning: {} rule(s) active",
            cfg.allowed_proxies.len()
        );
    }
    if locked.is_empty() {
        let _ = writeln!(out, "  HKLM Policy Locks: none");
    } else {
        let _ = writeln!(out, "  HKLM Policy Locks: {}", locked.join(", "));
    }

    let _ = writeln!(out, "\n[WinHTTP Current-User IE Proxy Config]");
    match pac.describe_config() {
        Ok(snap) => {
            let _ = writeln!(
                out,
                "  fAutoDetect (WPAD): {} (honored by pacgate: {})",
                snap.auto_detect,
                cfg.wpad_enabled && snap.auto_detect
            );
            let pac_url_redacted = snap.auto_config_url.as_deref().map(redact_url_for_log);
            let _ = writeln!(
                out,
                "  lpszAutoConfigUrl: {}",
                pac_url_redacted.as_deref().unwrap_or("<none>")
            );
            let _ = writeln!(
                out,
                "  lpszProxy: {}",
                snap.static_proxy.as_deref().unwrap_or("<none>")
            );
            let _ = writeln!(
                out,
                "  lpszProxyBypass: {}",
                snap.static_bypass.as_deref().unwrap_or("<none>")
            );
            let _ = writeln!(out, "  fAutoLogonIfChallenged: FALSE (enforced)");
        }
        Err(err) => {
            let _ = writeln!(out, "  Error reading WinHTTP IE config: {err}");
        }
    }

    let cname_cache = CnameCache::new(
        dns,
        cfg.cname_cache_ttl,
        cfg.cname_max_hops,
        cfg.cache_max_entries,
    );
    let mut spns_to_probe: Vec<String> = Vec::new();
    let mut seen_spns: HashSet<String> = HashSet::new();
    let mut had_error = false;

    let _ = writeln!(out, "\n[Live PAC & Proxy Route Probes]");
    for url in urls {
        let redacted = redact_url_for_log(url);
        let _ = writeln!(out, "  Target: {redacted}");
        match pac.resolve(url, false) {
            Ok(res) => {
                let _ = writeln!(out, "    Source: {}", pac_source_label(res.source));
                for (idx, hop) in res.hops.iter().enumerate() {
                    match hop {
                        ProxyHop::Direct => {
                            let _ = writeln!(out, "    Hop {}: DIRECT", idx.saturating_add(1));
                        }
                        ProxyHop::HttpProxy { host, port } => {
                            let ok = inspect_hop_and_collect_spn(
                                idx.saturating_add(1),
                                host,
                                *port,
                                cfg,
                                &cname_cache,
                                &mut spns_to_probe,
                                &mut seen_spns,
                                out,
                            );
                            if !ok {
                                had_error = true;
                            }
                        }
                    }
                }
            }
            Err(PacError::Unreachable { code, detail }) => {
                let _ = writeln!(out, "    PAC UNREACHABLE (code {code}: {detail})");
                let _ = writeln!(
                    out,
                    "    Off-VPN Policy Action: {}",
                    match cfg.off_vpn_policy {
                        OffVpnPolicy::FailClosed => "FAIL-CLOSED (503 pac-unreachable)",
                        OffVpnPolicy::Direct => "DIRECT (opt-in)",
                    }
                );
                if cfg.off_vpn_policy == OffVpnPolicy::FailClosed {
                    had_error = true;
                }
            }
            Err(err) => {
                let _ = writeln!(out, "    PAC ERROR: {err}");
                had_error = true;
            }
        }
    }

    let _ = writeln!(out, "\n[Kerberos SSPI Probes]");
    if spns_to_probe.is_empty() {
        let _ = writeln!(
            out,
            "  No DNS proxy hops discovered (literal-IP and DIRECT hops do not use Kerberos SPNs)."
        );
    } else {
        for spn in &spns_to_probe {
            let _ = writeln!(out, "  SPN: {spn}");
            let neg_ok = probe_sspi_package(
                auth,
                spn,
                AuthPackage::NegotiateKerberosOnly,
                "Negotiate (!ntlm)",
                out,
            );
            let _krb_ok = probe_sspi_package(
                auth,
                spn,
                AuthPackage::RawKerberos,
                "Raw Kerberos (comparison)",
                out,
            );
            if !neg_ok {
                had_error = true;
            }
        }
    }

    if had_error {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn inspect_hop<D: CnameResolver, W: Write>(
    hop_num: usize,
    host: &str,
    port: u16,
    cfg: &pacgate_core::policy::ProxyConfig,
    cname_cache: &CnameCache<D>,
    out: &mut W,
) -> bool {
    let mut unused_spns = Vec::new();
    let mut unused_seen = HashSet::new();
    inspect_hop_and_collect_spn(
        hop_num,
        host,
        port,
        cfg,
        cname_cache,
        &mut unused_spns,
        &mut unused_seen,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn inspect_hop_and_collect_spn<D: CnameResolver, W: Write>(
    hop_num: usize,
    host: &str,
    port: u16,
    cfg: &pacgate_core::policy::ProxyConfig,
    cname_cache: &CnameCache<D>,
    spns: &mut Vec<String>,
    seen_spns: &mut HashSet<String>,
    out: &mut W,
) -> bool {
    let pinned = !cfg.allowed_proxies.is_empty();
    let pre_allowed = is_proxy_allowed(host, &cfg.allowed_proxies);
    let pin_status = if !pinned {
        "unrestricted"
    } else if pre_allowed {
        "ALLOWED"
    } else {
        "BLOCKED"
    };

    if parse_literal_ip(host).is_some() {
        let _ = writeln!(
            out,
            "    Hop {hop_num}: PROXY {host}:{port} [literal IP — unauthenticated (no CNAME/Kerberos); pin={pin_status}]"
        );
        return pre_allowed;
    }

    if !pre_allowed {
        let _ = writeln!(
            out,
            "    Hop {hop_num}: PROXY {host}:{port} [BLOCKED by allowed_proxies pre-CNAME; DNS/SSPI skipped]"
        );
        return false;
    }

    match cname_cache.canonicalize(host) {
        Ok(CanonicalHost::DnsName(canon)) => {
            let post_allowed = is_proxy_allowed(&canon, &cfg.allowed_proxies);
            let post_label = if !pinned {
                "unrestricted"
            } else if post_allowed {
                "ALLOWED"
            } else {
                "BLOCKED"
            };
            let spn = format!("HTTP/{canon}");
            let _ = writeln!(
                out,
                "    Hop {hop_num}: PROXY {host}:{port} -> CNAME {canon} -> SPN {spn} [pin={post_label}]"
            );
            if post_allowed && seen_spns.insert(spn.clone()) {
                spns.push(spn);
            }
            post_allowed
        }
        Ok(CanonicalHost::LiteralIp(ip)) => {
            let _ = writeln!(
                out,
                "    Hop {hop_num}: PROXY {ip}:{port} [literal IP — unauthenticated (no CNAME/Kerberos)]"
            );
            true
        }
        Err(err) => {
            let _ = writeln!(
                out,
                "    Hop {hop_num}: PROXY {host}:{port} [CNAME ERROR: {err}]"
            );
            false
        }
    }
}

fn probe_sspi_package<A: KerberosAuth, W: Write>(
    auth: &A,
    spn: &str,
    package: AuthPackage,
    label: &str,
    out: &mut W,
) -> bool {
    let mut sess = match auth.begin_session(spn, package) {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(out, "    [{label}] FAIL: {err}");
            return false;
        }
    };

    match sess.next_token(None) {
        Ok(step) => {
            let mut token = step.token;
            let len = token.len();
            let mech = inspect_token_mechanism(token.as_slice());
            let guard_res = assert_not_ntlm_token(token.as_slice());
            // Immediately volatile-zeroize diagnostic probe token; NEVER print raw bytes.
            token.zeroize();
            match guard_res {
                Ok(()) => {
                    let _ = writeln!(
                        out,
                        "    [{label}] OK: mechanism={mech}, token_bytes={len}, continue_needed={}",
                        step.continue_needed
                    );
                    true
                }
                Err(err) => {
                    let _ = writeln!(
                        out,
                        "    [{label}] BLOCKED: mechanism={mech}, token_bytes={len} ({err})"
                    );
                    false
                }
            }
        }
        Err(AuthError::NoCredentials { spn, code }) => {
            let _ = writeln!(
                out,
                "    [{label}] NO CREDENTIALS (0x{code:08x}) — verify ticket with: klist get {spn}"
            );
            false
        }
        Err(err) => {
            let _ = writeln!(out, "    [{label}] FAIL: {err}");
            false
        }
    }
}

fn pac_source_label(source: PacSource) -> &'static str {
    match source {
        PacSource::PacScript => "WinHTTP PAC script",
        PacSource::StaticProxy => "IE static proxy",
        PacSource::StaticBypassDirect => "IE static bypass (DIRECT)",
        PacSource::NoProxyConfigured => "No proxy configured (DIRECT)",
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use pacgate_core::SecretBytes;
    use pacgate_core::error::{AuthError, DnsError, PacError};
    use pacgate_core::policy::{CliOverrides, resolve_policy};
    use pacgate_core::traits::{
        AuthPackage, AuthSession, AuthStep, CnameResolver, IeProxySnapshot, KerberosAuth,
        PacResolution, PacResolver, PacSource, ProxyHop,
    };

    use super::{run_check_url, run_diagnose};

    struct StubPac;
    impl PacResolver for StubPac {
        fn resolve(&self, url: &str, _force: bool) -> Result<PacResolution, PacError> {
            if url.contains("ader.example") {
                return Ok(PacResolution {
                    hops: vec![ProxyHop::HttpProxy {
                        host: "198.51.100.10".to_owned(),
                        port: 8080,
                    }],
                    source: PacSource::PacScript,
                });
            }
            if url.contains("internal.example") {
                return Ok(PacResolution {
                    hops: vec![ProxyHop::Direct],
                    source: PacSource::PacScript,
                });
            }
            Ok(PacResolution {
                hops: vec![ProxyHop::HttpProxy {
                    host: "alias.proxy.example".to_owned(),
                    port: 8080,
                }],
                source: PacSource::PacScript,
            })
        }

        fn describe_config(&self) -> Result<IeProxySnapshot, PacError> {
            Ok(IeProxySnapshot {
                auto_detect: false,
                auto_config_url: Some(
                    "https://user:pac_pass@pac.example/proxy.pac?token=pac_secret".to_owned(),
                ),
                static_proxy: None,
                static_bypass: None,
            })
        }
    }

    struct StubDns {
        calls: AtomicUsize,
    }
    impl CnameResolver for StubDns {
        fn resolve_cname_step(&self, host: &str) -> Result<Option<String>, DnsError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if host == "alias.proxy.example" {
                Ok(Some("canon.proxy.example".to_owned()))
            } else {
                Ok(None)
            }
        }
    }

    struct StubSession {
        token: Vec<u8>,
    }
    impl AuthSession for StubSession {
        fn next_token(&mut self, _challenge: Option<&[u8]>) -> Result<AuthStep, AuthError> {
            Ok(AuthStep {
                token: SecretBytes::new(self.token.clone()),
                continue_needed: false,
            })
        }
    }

    struct StubAuth;
    impl KerberosAuth for StubAuth {
        fn begin_session(
            &self,
            _spn: &str,
            package: AuthPackage,
        ) -> Result<Box<dyn AuthSession>, AuthError> {
            let mut tok = vec![0x60, 0x30];
            if package == AuthPackage::NegotiateKerberosOnly {
                tok.extend_from_slice(&[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]);
            }
            tok.extend_from_slice(&[
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
            ]);
            tok.extend_from_slice(b"SUPER_SECRET_KERBEROS_TICKET_BYTES");
            Ok(Box::new(StubSession { token: tok }))
        }
    }

    #[test]
    fn diagnose_traces_cname_literal_ip_direct_and_never_prints_token_bytes() {
        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");
        let dns = StubDns {
            calls: AtomicUsize::new(0),
        };
        let urls = vec![
            "https://github.com/org/repo?token=secret_query".to_owned(),
            "https://service.ader.example/".to_owned(),
            "https://internal.example/".to_owned(),
        ];

        let mut buf = Vec::new();
        let code = run_diagnose(
            &urls, "test-os", &resolved, &StubPac, dns, &StubAuth, &mut buf,
        );
        assert_eq!(code, ExitCode::SUCCESS);

        let text = String::from_utf8(buf).expect("utf8");
        assert!(text.contains("lpszAutoConfigUrl: https://pac.example/proxy.pac"));
        assert!(!text.contains("pac_pass"));
        assert!(!text.contains("pac_secret"));
        assert!(text.contains("CNAME canon.proxy.example -> SPN HTTP/canon.proxy.example"));
        assert!(text.contains("literal IP — unauthenticated (no CNAME/Kerberos)"));
        assert!(text.contains("DIRECT"));
        assert!(text.contains("[Negotiate (!ntlm)] OK: mechanism=SPNEGO-Kerberos"));
        assert!(text.contains("[Raw Kerberos (comparison)] OK: mechanism=Raw-Kerberos"));
        assert!(!text.contains("SUPER_SECRET_KERBEROS_TICKET_BYTES"));
        assert!(!text.contains("secret_query"));
    }

    #[test]
    fn check_url_reports_literal_ip_without_dns_lookup() {
        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");
        let dns = StubDns {
            calls: AtomicUsize::new(0),
        };
        let mut buf = Vec::new();
        let code = run_check_url(
            "https://service.ader.example/",
            &resolved,
            &StubPac,
            dns,
            &mut buf,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        let text = String::from_utf8(buf).expect("utf8");
        assert!(text.contains("198.51.100.10:8080"));
        assert!(text.contains("literal IP"));
    }

    #[test]
    fn diagnose_uses_installed_manifest_defaults_without_overriding_cli_or_hklm() {
        use pacgate_core::policy::{HklmPolicyOverrides, UserAgentMode};
        use pacgate_core::setup::manifest::{InstallManifest, MANIFEST_SCHEMA_VERSION};
        use pacgate_core::setup::wslconfig::WslConfigSnapshot;

        let manifest = InstallManifest {
            schema: MANIFEST_SCHEMA_VERSION,
            installed_exe: r"C:\Users\dev\AppData\Local\Programs\pacgate\pacgate.exe".to_owned(),
            port: 8118,
            user_agent_mode: UserAgentMode::Curl,
            managed_proxy_ports: vec![8118],
            path_added_dir: None,
            pending_path_added_dirs: Vec::new(),
            env_managed: true,
            orig_http_proxy: None,
            orig_http_proxy_kind: None,
            orig_https_proxy: None,
            orig_https_proxy_kind: None,
            orig_no_proxy: None,
            orig_no_proxy_kind: None,
            wslconfig_managed: false,
            wslconfig_snapshot: WslConfigSnapshot::default(),
            configured_wsl_distros: Vec::new(),
            wsl_configured_port: None,
        };

        // 1. Unlocked, no CLI overrides -> manifest port and user_agent_mode apply.
        let mut resolved = resolve_policy(None, CliOverrides::default()).expect("default");
        super::apply_installed_manifest_defaults(&mut resolved, &manifest, None, None);
        assert_eq!(resolved.config.port, 8118);
        assert_eq!(resolved.config.user_agent_mode, UserAgentMode::Curl);

        let mut buf = Vec::new();
        let _ = run_diagnose(
            &["https://service.ader.example/".to_owned()],
            "test-os",
            &resolved,
            &StubPac,
            StubDns {
                calls: AtomicUsize::new(0),
            },
            &StubAuth,
            &mut buf,
        );
        let text = String::from_utf8(buf).expect("utf8");
        assert!(text.contains("Listen: 127.0.0.1:8118"));
        assert!(text.contains("User-Agent Mode: curl (curl/8.14.1)"));

        // 2. Explicit CLI overrides win over manifest.
        let mut with_cli = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(3129),
                user_agent_mode: Some(UserAgentMode::Forward),
                ..CliOverrides::default()
            },
        )
        .expect("cli overrides");
        super::apply_installed_manifest_defaults(
            &mut with_cli,
            &manifest,
            Some(3129),
            Some(UserAgentMode::Forward),
        );
        assert_eq!(with_cli.config.port, 3129);
        assert_eq!(with_cli.config.user_agent_mode, UserAgentMode::Forward);

        // 3. HKLM-locked ListenPort wins over manifest, while unlocked user_agent_mode still applies.
        let mut with_hklm = resolve_policy(
            Some(HklmPolicyOverrides {
                listen_port: Some(3128),
                ..HklmPolicyOverrides::default()
            }),
            CliOverrides::default(),
        )
        .expect("hklm");
        super::apply_installed_manifest_defaults(&mut with_hklm, &manifest, None, None);
        assert_eq!(with_hklm.config.port, 3128);
        assert_eq!(with_hklm.config.user_agent_mode, UserAgentMode::Curl);
    }
}
