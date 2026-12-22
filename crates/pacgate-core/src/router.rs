// SPDX-License-Identifier: Apache-2.0

//! Core HTTP/HTTPS proxy routing engine implementing:
//! - Live PAC failover (transport errors only; never falls back to DIRECT on 407 or 403)
//! - Literal IPv4/IPv6 proxy passthrough (no DNS CNAME / no Kerberos SPN; 502 on 407)
//! - Optional pre- and post-CNAME upstream proxy pinning (`allowed_proxies`)
//! - Reactive-then-cached preemptive Kerberos-only SSPI (`!ntlm` + safe-core NTLM guard)
//! - `Connection: close` plain-HTTP streaming and raw `CONNECT` TCP splicing

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use crate::auth_cache::AuthRequirementCache;
use crate::auth_guard::assert_not_ntlm_token;
use crate::base64;
use crate::cname_cache::{CanonicalHost, CnameCache};
use crate::error::{AuthError, PacError, ParseError};
use crate::http::{
    BodyFraming, HttpHeader, HttpMethod, NegotiateChallenge, ParsedRequest, ParsedResponse,
    RequestTarget, extract_negotiate_challenge, format_host_for_authority, parse_request_head,
    parse_response_head, read_head, strip_hop_by_hop_headers,
};
use crate::log::{LogLevel, Logger, redact_url_for_log};
use crate::policy::{DEFAULT_CURL_USER_AGENT, OffVpnPolicy, ProxyConfig, UserAgentMode};
use crate::proxy_pin::{is_forbidden_target_host, is_proxy_allowed, parse_literal_ip};
use crate::traits::{
    AuthPackage, AuthSession, CnameResolver, Dialer, KerberosAuth, PacResolver, ProxyHop,
    SystemDialer,
};
use crate::tunnel::splice_bidirectional;

const STREAM_BUF_BYTES: usize = 16_384;
const MAX_AUTH_RETRY_LEGS: usize = 2;
const MAX_CHUNK_LINE_BYTES: usize = 1_024;
const MAX_TRAILER_BYTES: usize = 8_192;

/// Core proxy request handler combining PAC, forward CNAME, Kerberos SSPI, and TCP transport.
pub struct ProxyEngine<P: PacResolver, D: CnameResolver, A: KerberosAuth> {
    config: ProxyConfig,
    pac: P,
    cname_cache: CnameCache<D>,
    auth_cache: AuthRequirementCache,
    auth: A,
    dialer: Box<dyn Dialer>,
    logger: Arc<Logger>,
    shutdown: Arc<AtomicBool>,
}

impl<P: PacResolver, D: CnameResolver, A: KerberosAuth> ProxyEngine<P, D, A> {
    /// Constructs a new proxy engine using [`SystemDialer`].
    #[must_use]
    pub fn new(
        config: ProxyConfig,
        pac: P,
        dns: D,
        auth: A,
        logger: Arc<Logger>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self::with_dialer(
            config,
            pac,
            dns,
            auth,
            Box::new(SystemDialer),
            logger,
            shutdown,
        )
    }

    /// Constructs a new proxy engine with a custom [`Dialer`] (for integration tests).
    #[must_use]
    pub fn with_dialer(
        config: ProxyConfig,
        pac: P,
        dns: D,
        auth: A,
        dialer: Box<dyn Dialer>,
        logger: Arc<Logger>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        let cname_cache = CnameCache::new(
            dns,
            config.cname_cache_ttl,
            config.cname_max_hops,
            config.cache_max_entries,
        );
        let auth_cache = AuthRequirementCache::new(config.cache_max_entries);
        Self {
            config,
            pac,
            cname_cache,
            auth_cache,
            auth,
            dialer,
            logger,
            shutdown,
        }
    }

    /// Returns the active validated configuration.
    #[must_use]
    pub fn config(&self) -> &ProxyConfig {
        &self.config
    }

    /// Returns the shared shutdown flag.
    #[must_use]
    pub fn shutdown_flag(&self) -> &Arc<AtomicBool> {
        &self.shutdown
    }

    /// Returns the structured logger.
    #[must_use]
    pub fn logger(&self) -> &Arc<Logger> {
        &self.logger
    }

    /// Handles a single accepted loopback client TCP connection end-to-end.
    pub fn handle_client(&self, conn_id: u64, mut client: TcpStream) {
        let started = Instant::now();
        let _ = client.set_read_timeout(Some(self.config.header_read_timeout));
        let _ = client.set_write_timeout(Some(self.config.handshake_timeout));

        let head_read = match read_head(&mut client, self.config.max_header_bytes) {
            Ok(h) => h,
            Err(ParseError::UnexpectedEof) => return,
            Err(ParseError::HeadersTooLarge { .. }) => {
                let _ = write_tcp_error_response(
                    &mut client,
                    431,
                    "Request Header Fields Too Large",
                    Some("headers-too-large"),
                );
                self.log_error(conn_id, "-", "-", 431, "headers-too-large", started);
                return;
            }
            Err(err) => {
                let _ = write_tcp_error_response(
                    &mut client,
                    400,
                    "Bad Request",
                    Some("malformed-http"),
                );
                self.log_error(conn_id, "-", "-", 400, &err.to_string(), started);
                return;
            }
        };

        let req = match parse_request_head(&head_read.head) {
            Ok(r) => r,
            Err(err) => {
                let _ = write_tcp_error_response(
                    &mut client,
                    400,
                    "Bad Request",
                    Some("malformed-http"),
                );
                self.log_error(conn_id, "-", "-", 400, &err.to_string(), started);
                return;
            }
        };

        let target_authority = req.target.authority();
        let method_str = req.method.as_str();

        if is_forbidden_target_host(req.target.host()) {
            let _ =
                write_tcp_error_response(&mut client, 403, "Forbidden", Some("forbidden-target"));
            self.log_error(
                conn_id,
                method_str,
                &target_authority,
                403,
                "forbidden-loopback-target",
                started,
            );
            return;
        }

        if req.method == HttpMethod::Connect
            && !self
                .config
                .allowed_connect_ports
                .contains(&req.target.port())
        {
            let _ =
                write_tcp_error_response(&mut client, 403, "Forbidden", Some("port-not-allowed"));
            self.log_error(
                conn_id,
                method_str,
                &target_authority,
                403,
                "connect-port-not-allowed",
                started,
            );
            return;
        }

        let pac_url = req.target.pac_url();
        let hops = match self.pac.resolve(&pac_url, false) {
            Ok(res) if !res.hops.is_empty() => res.hops,
            Ok(_) => vec![ProxyHop::Direct],
            Err(PacError::Unreachable { .. }) => match self.config.off_vpn_policy {
                OffVpnPolicy::FailClosed => {
                    let _ = write_tcp_error_response(
                        &mut client,
                        503,
                        "Service Unavailable",
                        Some("pac-unreachable"),
                    );
                    self.log_error(
                        conn_id,
                        method_str,
                        &target_authority,
                        503,
                        "pac-unreachable",
                        started,
                    );
                    return;
                }
                OffVpnPolicy::Direct => vec![ProxyHop::Direct],
            },
            Err(PacError::UnsupportedProxyScheme(_)) => {
                let _ = write_tcp_error_response(
                    &mut client,
                    502,
                    "Bad Gateway",
                    Some("unsupported-proxy-scheme"),
                );
                self.log_error(
                    conn_id,
                    method_str,
                    &target_authority,
                    502,
                    "unsupported-proxy-scheme",
                    started,
                );
                return;
            }
            Err(err) => {
                let _ =
                    write_tcp_error_response(&mut client, 502, "Bad Gateway", Some("pac-error"));
                self.log_error(
                    conn_id,
                    method_str,
                    &target_authority,
                    502,
                    &err.to_string(),
                    started,
                );
                return;
            }
        };

        // Pre-read small plain-HTTP body once if needed for cold 407 replay across hops,
        // EXCEPT when the client sent `Expect: 100-continue` (the client is waiting for an
        // interim 100 Continue from upstream before transmitting the body).
        let expect_100_continue = has_expect_100_continue(&req.headers);
        let mut client_leftover = head_read.leftover;
        let cold_body = if expect_100_continue {
            None
        } else {
            match maybe_buffer_small_request_body(
                &mut client,
                &mut client_leftover,
                req.framing,
                self.config.max_cold_replay_body_bytes,
            ) {
                Ok(body) => body,
                Err(err) => {
                    let _ = write_tcp_error_response(
                        &mut client,
                        400,
                        "Bad Request",
                        Some("body-read-error"),
                    );
                    self.log_error(
                        conn_id,
                        method_str,
                        &target_authority,
                        400,
                        &err.to_string(),
                        started,
                    );
                    return;
                }
            }
        };

        let mut queue: std::collections::VecDeque<ProxyHop> = hops.into();
        let mut failed_proxies: Vec<(String, u16)> = Vec::new();
        let mut refreshed_pac = false;
        let mut last_connect_err: Option<String> = None;

        while let Some(hop) = queue.pop_front() {
            match hop {
                ProxyHop::Direct => {
                    match self.handle_direct(
                        conn_id,
                        &mut client,
                        &req,
                        &client_leftover,
                        cold_body.as_deref(),
                        started,
                    ) {
                        Ok(()) => return,
                        Err(HopOutcome::ConnectFailed(msg)) => {
                            last_connect_err = Some(msg);
                        }
                        Err(HopOutcome::Responded) => return,
                    }
                }
                ProxyHop::HttpProxy { host, port } => {
                    match self.handle_http_proxy(
                        conn_id,
                        &mut client,
                        &req,
                        &client_leftover,
                        cold_body.as_deref(),
                        &host,
                        port,
                        started,
                    ) {
                        Ok(()) => return,
                        Err(HopOutcome::ConnectFailed(msg)) => {
                            self.cname_cache.invalidate_all();
                            self.auth_cache.invalidate_all();
                            last_connect_err = Some(msg);
                            failed_proxies.push((host.to_ascii_lowercase(), port));
                            if !refreshed_pac {
                                refreshed_pac = true;
                                match self.pac.resolve(&pac_url, true) {
                                    Ok(res) => {
                                        let fresh = if res.hops.is_empty() {
                                            vec![ProxyHop::Direct]
                                        } else {
                                            res.hops
                                        };
                                        queue = fresh
                                            .into_iter()
                                            .filter(|h| {
                                                !matches!(
                                                    h,
                                                    ProxyHop::HttpProxy {
                                                        host: h_host,
                                                        port: h_port
                                                    } if failed_proxies.iter().any(|(fh, fp)| {
                                                        *fp == *h_port
                                                            && fh.eq_ignore_ascii_case(h_host)
                                                    })
                                                )
                                            })
                                            .collect();
                                    }
                                    Err(PacError::Unreachable { .. }) => {
                                        match self.config.off_vpn_policy {
                                            OffVpnPolicy::FailClosed => {
                                                let _ = write_tcp_error_response(
                                                    &mut client,
                                                    503,
                                                    "Service Unavailable",
                                                    Some("pac-unreachable"),
                                                );
                                                self.log_error(
                                                    conn_id,
                                                    method_str,
                                                    &target_authority,
                                                    503,
                                                    "pac-unreachable",
                                                    started,
                                                );
                                                return;
                                            }
                                            OffVpnPolicy::Direct => {
                                                queue = std::collections::VecDeque::from([
                                                    ProxyHop::Direct,
                                                ]);
                                            }
                                        }
                                    }
                                    Err(PacError::UnsupportedProxyScheme(_)) => {
                                        let _ = write_tcp_error_response(
                                            &mut client,
                                            502,
                                            "Bad Gateway",
                                            Some("unsupported-proxy-scheme"),
                                        );
                                        self.log_error(
                                            conn_id,
                                            method_str,
                                            &target_authority,
                                            502,
                                            "unsupported-proxy-scheme",
                                            started,
                                        );
                                        return;
                                    }
                                    Err(err) => {
                                        let _ = write_tcp_error_response(
                                            &mut client,
                                            502,
                                            "Bad Gateway",
                                            Some("pac-error"),
                                        );
                                        self.log_error(
                                            conn_id,
                                            method_str,
                                            &target_authority,
                                            502,
                                            &err.to_string(),
                                            started,
                                        );
                                        return;
                                    }
                                }
                            }
                        }
                        Err(HopOutcome::Responded) => return,
                    }
                }
            }
        }

        let _ = write_tcp_error_response(
            &mut client,
            502,
            "Bad Gateway",
            Some("upstream-unreachable"),
        );
        let err_msg = last_connect_err.unwrap_or_else(|| "all upstream hops failed".to_owned());
        self.log_error(
            conn_id,
            method_str,
            &target_authority,
            502,
            &err_msg,
            started,
        );
    }

    fn handle_direct(
        &self,
        conn_id: u64,
        client: &mut TcpStream,
        req: &ParsedRequest,
        client_leftover: &[u8],
        buffered_body: Option<&[u8]>,
        started: Instant,
    ) -> Result<(), HopOutcome> {
        let upstream = match self.dialer.connect_direct(
            req.target.host(),
            req.target.port(),
            self.config.upstream_connect_timeout,
        ) {
            Ok(s) => s,
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                let _ =
                    write_tcp_error_response(client, 403, "Forbidden", Some("forbidden-target"));
                self.log_error(
                    conn_id,
                    req.method.as_str(),
                    &req.target.authority(),
                    403,
                    &err.to_string(),
                    started,
                );
                return Err(HopOutcome::Responded);
            }
            Err(err) => return Err(HopOutcome::ConnectFailed(err.to_string())),
        };

        let _ = upstream.set_read_timeout(Some(self.config.handshake_timeout));
        let _ = upstream.set_write_timeout(Some(self.config.handshake_timeout));

        if req.method == HttpMethod::Connect {
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .is_err()
            {
                return Err(HopOutcome::Responded);
            }
            let client_clone = match client.try_clone() {
                Ok(c) => c,
                Err(_) => return Err(HopOutcome::Responded),
            };
            let stats = splice_bidirectional(
                client_clone,
                upstream,
                client_leftover,
                &[],
                self.config.idle_tunnel_timeout,
                &self.shutdown,
            )
            .unwrap_or_default();

            self.log_transaction(
                conn_id,
                req,
                "DIRECT",
                "-",
                200,
                stats.bytes_client_to_upstream,
                stats.bytes_upstream_to_client,
                started,
            );
            return Ok(());
        }

        let mut upstream = upstream;
        let path_and_query = match &req.target {
            RequestTarget::AbsoluteHttp { path_and_query, .. } => path_and_query.as_str(),
            RequestTarget::Connect { .. } => "/",
        };
        let req_bytes =
            build_plain_http_request_head(req, path_and_query, None, false, UserAgentMode::Forward);
        if upstream.write_all(&req_bytes).is_err() {
            let _ =
                write_tcp_error_response(client, 502, "Bad Gateway", Some("upstream-write-failed"));
            return Err(HopOutcome::Responded);
        }

        let (bytes_in, parsed_resp, resp_leftover) =
            if buffered_body.is_none() && req.framing != BodyFraming::None {
                match stream_upload_and_read_final_response(
                    client,
                    &mut upstream,
                    client_leftover,
                    req.framing,
                    req.method,
                    false,
                    self.config.max_header_bytes,
                    self.config.handshake_timeout,
                    req_bytes.len() as u64,
                ) {
                    Ok(triple) => triple,
                    Err((code, err_str)) => {
                        let _ = write_tcp_error_response(client, 502, "Bad Gateway", Some(code));
                        self.log_error(
                            conn_id,
                            req.method.as_str(),
                            &req.target.authority(),
                            502,
                            &err_str,
                            started,
                        );
                        return Err(HopOutcome::Responded);
                    }
                }
            } else {
                let bytes_in = match forward_request_body(
                    client,
                    client_leftover,
                    buffered_body,
                    req.framing,
                    &mut upstream,
                ) {
                    Ok(n) => n.saturating_add(req_bytes.len() as u64),
                    Err(err) => {
                        let _ = write_tcp_error_response(
                            client,
                            502,
                            "Bad Gateway",
                            Some("body-relay-failed"),
                        );
                        self.log_error(
                            conn_id,
                            req.method.as_str(),
                            &req.target.authority(),
                            502,
                            &err.to_string(),
                            started,
                        );
                        return Err(HopOutcome::Responded);
                    }
                };
                match read_final_response_head(
                    &mut upstream,
                    client,
                    self.config.max_header_bytes,
                    req.method,
                    false,
                ) {
                    Ok((resp, leftover)) => (bytes_in, resp, leftover),
                    Err(err) => {
                        let _ = write_tcp_error_response(
                            client,
                            502,
                            "Bad Gateway",
                            Some("upstream-bad-response"),
                        );
                        self.log_error(
                            conn_id,
                            req.method.as_str(),
                            &req.target.authority(),
                            502,
                            &err.to_string(),
                            started,
                        );
                        return Err(HopOutcome::Responded);
                    }
                }
            };

        match relay_http_response(
            client,
            &mut upstream,
            &parsed_resp,
            &resp_leftover,
            &req.version,
        ) {
            Ok(bytes_out) => {
                self.log_transaction(
                    conn_id,
                    req,
                    "DIRECT",
                    "-",
                    parsed_resp.status,
                    bytes_in,
                    bytes_out,
                    started,
                );
                graceful_shutdown_client(client);
                Ok(())
            }
            Err(err) => {
                self.log_error(
                    conn_id,
                    req.method.as_str(),
                    &req.target.authority(),
                    parsed_resp.status,
                    &format!("response-body-relay-failed: {err}"),
                    started,
                );
                Err(HopOutcome::Responded)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_http_proxy(
        &self,
        conn_id: u64,
        client: &mut TcpStream,
        req: &ParsedRequest,
        client_leftover: &[u8],
        buffered_body: Option<&[u8]>,
        proxy_host: &str,
        proxy_port: u16,
        started: Instant,
    ) -> Result<(), HopOutcome> {
        let hop_label = format!(
            "PROXY {}:{}",
            format_host_for_authority(proxy_host),
            proxy_port
        );

        // Optional pre-connect proxy pinning check (no-op when allowed_proxies is empty).
        if !self.config.allowed_proxies.is_empty()
            && !is_proxy_allowed(proxy_host, &self.config.allowed_proxies)
        {
            let _ = write_tcp_error_response(client, 403, "Forbidden", Some("proxy-not-allowed"));
            self.logger.log(
                LogLevel::Warn,
                "proxy_pin_rejected_pre_cname",
                &[
                    ("conn", &conn_id.to_string()),
                    ("proxy", &hop_label),
                    ("target", &req.target.authority()),
                ],
            );
            return Err(HopOutcome::Responded);
        }

        let is_literal_ip = parse_literal_ip(proxy_host).is_some();

        // When proxy pinning is configured, also enforce post-CNAME pinning for all DNS proxies
        // before connecting, even if the proxy does not require Kerberos authentication.
        if !self.config.allowed_proxies.is_empty() && !is_literal_ip {
            match self.cname_cache.canonicalize(proxy_host) {
                Ok(CanonicalHost::DnsName(canon_host)) => {
                    if !is_proxy_allowed(&canon_host, &self.config.allowed_proxies) {
                        let _ = write_tcp_error_response(
                            client,
                            403,
                            "Forbidden",
                            Some("proxy-not-allowed"),
                        );
                        self.logger.log(
                            LogLevel::Warn,
                            "proxy_pin_rejected_post_cname",
                            &[
                                ("conn", &conn_id.to_string()),
                                ("proxy", &hop_label),
                                ("canonical", &canon_host),
                                ("target", &req.target.authority()),
                            ],
                        );
                        return Err(HopOutcome::Responded);
                    }
                }
                Ok(CanonicalHost::LiteralIp(_)) => {}
                Err(err) => {
                    let _ = write_tcp_error_response(
                        client,
                        502,
                        "Bad Gateway",
                        Some("dns-cname-failed"),
                    );
                    self.log_error(
                        conn_id,
                        req.method.as_str(),
                        &req.target.authority(),
                        502,
                        &err.to_string(),
                        started,
                    );
                    return Err(HopOutcome::Responded);
                }
            }
        }

        let mut upstream = self
            .dialer
            .connect(proxy_host, proxy_port, self.config.upstream_connect_timeout)
            .map_err(|e| HopOutcome::ConnectFailed(e.to_string()))?;

        let _ = upstream.set_read_timeout(Some(self.config.handshake_timeout));
        let _ = upstream.set_write_timeout(Some(self.config.handshake_timeout));

        let cached_kerberos =
            !is_literal_ip && self.auth_cache.requires_kerberos(proxy_host, proxy_port);
        let can_replay_body = req.method == HttpMethod::Connect
            || matches!(req.framing, BodyFraming::None)
            || buffered_body.is_some();

        let mut spn_host_for_log = "-".to_owned();
        let mut session: Option<Box<dyn AuthSession>> = None;
        let mut used_auth = false;

        // Acquire preemptive Kerberos token ONLY for DNS proxies already cached as requiring Kerberos.
        let mut auth_header_value = if cached_kerberos {
            let (canon, sess, header_val) = match self
                .init_kerberos_session(conn_id, client, proxy_host, &hop_label, req, started)
            {
                Ok(triple) => triple,
                Err(()) => return Err(HopOutcome::Responded),
            };
            spn_host_for_log = canon;
            session = Some(sess);
            used_auth = true;
            Some(header_val)
        } else {
            None
        };

        let mut auth_retries: usize = 0;

        loop {
            let mut current_auth_header = auth_header_value.take();
            let is_connect = req.method == HttpMethod::Connect;
            let (bytes_in, parsed_resp, resp_leftover) = if is_connect {
                let mut head_bytes = build_connect_request(
                    &req.target.authority(),
                    &req.headers,
                    current_auth_header.as_ref().map(|s| s.as_str()),
                    self.config.user_agent_mode,
                );
                let head_len = head_bytes.len() as u64;
                let write_res = upstream.write_all(&head_bytes);
                // Immediately zeroize serialized header bytes and auth header (ANSSI-PA-074 R27).
                pacgate_secret::zeroize_slice(&mut head_bytes);
                if let Some(ref mut sec) = current_auth_header {
                    sec.zeroize();
                }
                drop(current_auth_header);
                if write_res.is_err() {
                    let _ = write_tcp_error_response(
                        client,
                        502,
                        "Bad Gateway",
                        Some("proxy-write-failed"),
                    );
                    return Err(HopOutcome::Responded);
                }
                match read_final_response_head(
                    &mut upstream,
                    client,
                    self.config.max_header_bytes,
                    req.method,
                    true,
                ) {
                    Ok((resp, leftover)) => (head_len, resp, leftover),
                    Err(err) => {
                        let _ = write_tcp_error_response(
                            client,
                            502,
                            "Bad Gateway",
                            Some("upstream-bad-response"),
                        );
                        self.log_error(
                            conn_id,
                            req.method.as_str(),
                            &req.target.authority(),
                            502,
                            &err.to_string(),
                            started,
                        );
                        return Err(HopOutcome::Responded);
                    }
                }
            } else {
                let full_uri = match &req.target {
                    RequestTarget::AbsoluteHttp { full_uri, .. } => full_uri.as_str(),
                    RequestTarget::Connect { .. } => "/",
                };
                // Keep-alive during replayable single-transaction 407 legs so multi-leg SPNEGO
                // can reuse the socket; upstream socket is always closed after this transaction.
                let keep_alive_for_auth =
                    !is_literal_ip && can_replay_body && auth_retries < MAX_AUTH_RETRY_LEGS;
                let mut head_bytes = build_plain_http_request_head(
                    req,
                    full_uri,
                    current_auth_header.as_ref().map(|s| s.as_str()),
                    keep_alive_for_auth,
                    self.config.user_agent_mode,
                );
                let head_len = head_bytes.len() as u64;
                let write_res = upstream.write_all(&head_bytes);
                pacgate_secret::zeroize_slice(&mut head_bytes);
                if let Some(ref mut sec) = current_auth_header {
                    sec.zeroize();
                }
                drop(current_auth_header);
                if write_res.is_err() {
                    let _ = write_tcp_error_response(
                        client,
                        502,
                        "Bad Gateway",
                        Some("proxy-write-failed"),
                    );
                    return Err(HopOutcome::Responded);
                }

                // For unbuffered streaming uploads (large bodies, chunked, or Expect: 100-continue),
                // monitor upstream responses concurrently so early 407 challenges (before the body
                // finishes) are captured and cached, and 100 Continue is forwarded cleanly.
                if buffered_body.is_none() && req.framing != BodyFraming::None {
                    match stream_upload_and_read_final_response(
                        client,
                        &mut upstream,
                        client_leftover,
                        req.framing,
                        req.method,
                        false,
                        self.config.max_header_bytes,
                        self.config.handshake_timeout,
                        head_len,
                    ) {
                        Ok(triple) => triple,
                        Err((code, err_str)) => {
                            let _ =
                                write_tcp_error_response(client, 502, "Bad Gateway", Some(code));
                            self.log_error(
                                conn_id,
                                req.method.as_str(),
                                &req.target.authority(),
                                502,
                                &err_str,
                                started,
                            );
                            return Err(HopOutcome::Responded);
                        }
                    }
                } else {
                    let body_len = match forward_request_body(
                        client,
                        client_leftover,
                        buffered_body,
                        req.framing,
                        &mut upstream,
                    ) {
                        Ok(n) => n.saturating_add(head_len),
                        Err(err) => {
                            let _ = write_tcp_error_response(
                                client,
                                502,
                                "Bad Gateway",
                                Some("body-relay-failed"),
                            );
                            self.log_error(
                                conn_id,
                                req.method.as_str(),
                                &req.target.authority(),
                                502,
                                &err.to_string(),
                                started,
                            );
                            return Err(HopOutcome::Responded);
                        }
                    };
                    match read_final_response_head(
                        &mut upstream,
                        client,
                        self.config.max_header_bytes,
                        req.method,
                        false,
                    ) {
                        Ok((resp, leftover)) => (body_len, resp, leftover),
                        Err(err) => {
                            let _ = write_tcp_error_response(
                                client,
                                502,
                                "Bad Gateway",
                                Some("upstream-bad-response"),
                            );
                            self.log_error(
                                conn_id,
                                req.method.as_str(),
                                &req.target.authority(),
                                502,
                                &err.to_string(),
                                started,
                            );
                            return Err(HopOutcome::Responded);
                        }
                    }
                }
            };

            if parsed_resp.status == 407 {
                // Literal IP proxies cannot authenticate with Kerberos SPNs; never fall back to NTLM or DIRECT.
                if is_literal_ip {
                    let err = AuthError::LiteralIpAuthUnsupported {
                        ip: proxy_host.to_owned(),
                    };
                    let _ = write_tcp_error_response(
                        client,
                        502,
                        "Bad Gateway",
                        Some("literal-ip-auth-unsupported"),
                    );
                    self.log_error(
                        conn_id,
                        req.method.as_str(),
                        &req.target.authority(),
                        502,
                        &err.to_string(),
                        started,
                    );
                    return Err(HopOutcome::Responded);
                }

                let challenge = match extract_negotiate_challenge(&parsed_resp.headers) {
                    Ok(c) => c,
                    Err(err) => {
                        let _ = write_tcp_error_response(
                            client,
                            502,
                            "Bad Gateway",
                            Some("invalid-proxy-auth-challenge"),
                        );
                        self.log_error(
                            conn_id,
                            req.method.as_str(),
                            &req.target.authority(),
                            502,
                            &err.to_string(),
                            started,
                        );
                        return Err(HopOutcome::Responded);
                    }
                };

                if matches!(challenge, NegotiateChallenge::NotOffered) {
                    let _ = write_tcp_error_response(
                        client,
                        502,
                        "Bad Gateway",
                        Some("negotiate-not-offered"),
                    );
                    self.log_error(
                        conn_id,
                        req.method.as_str(),
                        &req.target.authority(),
                        502,
                        &AuthError::NegotiateNotOffered.to_string(),
                        started,
                    );
                    return Err(HopOutcome::Responded);
                }

                // If this was a cold streaming request with a large body (> 64 KiB) that cannot be
                // replayed, cache requires_kerberos so the client's next attempt sends preemptive auth.
                if !can_replay_body {
                    self.auth_cache
                        .mark_requires_kerberos(proxy_host, proxy_port);
                    let _ = write_tcp_error_response(
                        client,
                        502,
                        "Bad Gateway",
                        Some("cold-streaming-407-retry"),
                    );
                    self.log_error(
                        conn_id,
                        req.method.as_str(),
                        &req.target.authority(),
                        502,
                        "cold-streaming-407-cached-for-retry",
                        started,
                    );
                    return Err(HopOutcome::Responded);
                }

                if auth_retries >= MAX_AUTH_RETRY_LEGS {
                    if used_auth {
                        self.auth_cache.evict(proxy_host, proxy_port);
                    }
                    let _ = write_tcp_error_response(
                        client,
                        502,
                        "Bad Gateway",
                        Some("proxy-auth-failed"),
                    );
                    self.log_error(
                        conn_id,
                        req.method.as_str(),
                        &req.target.authority(),
                        502,
                        &AuthError::MaxAuthLegsExceeded.to_string(),
                        started,
                    );
                    return Err(HopOutcome::Responded);
                }
                auth_retries = auth_retries.saturating_add(1);

                // Drain the 407 response body cleanly before reusing the socket; if draining fails
                // or exceeds the safety cap, reconnect cleanly so the next leg cannot desync.
                let drain_ok = !parsed_resp.connection_close
                    && drain_response_body(&mut upstream, &parsed_resp, &resp_leftover).is_ok();

                let server_token_opt = match challenge {
                    NegotiateChallenge::OfferedWithToken(tok) => Some(tok),
                    NegotiateChallenge::OfferedBare | NegotiateChallenge::NotOffered => None,
                };

                // If upstream closed the connection or body could not be drained cleanly,
                // reconnect and start a fresh SSPI context.
                let need_new_conn = parsed_resp.connection_close
                    || !drain_ok
                    || matches!(parsed_resp.framing, BodyFraming::UntilEof);
                if need_new_conn {
                    upstream = match self.dialer.connect(
                        proxy_host,
                        proxy_port,
                        self.config.upstream_connect_timeout,
                    ) {
                        Ok(s) => s,
                        Err(err) => {
                            let _ = write_tcp_error_response(
                                client,
                                502,
                                "Bad Gateway",
                                Some("proxy-reconnect-failed"),
                            );
                            self.log_error(
                                conn_id,
                                req.method.as_str(),
                                &req.target.authority(),
                                502,
                                &err.to_string(),
                                started,
                            );
                            return Err(HopOutcome::Responded);
                        }
                    };
                    let _ = upstream.set_read_timeout(Some(self.config.handshake_timeout));
                    let _ = upstream.set_write_timeout(Some(self.config.handshake_timeout));
                    session = None;
                }

                match session.as_mut() {
                    None => {
                        let (canon, sess, header_val) = match self.init_kerberos_session(
                            conn_id, client, proxy_host, &hop_label, req, started,
                        ) {
                            Ok(triple) => triple,
                            Err(()) => return Err(HopOutcome::Responded),
                        };
                        spn_host_for_log = canon;
                        session = Some(sess);
                        auth_header_value = Some(header_val);
                        used_auth = true;
                    }
                    Some(existing_session) => {
                        let step = match existing_session.next_token(server_token_opt.as_deref()) {
                            Ok(s) => s,
                            Err(err) => {
                                let _ = write_tcp_error_response(
                                    client,
                                    502,
                                    "Bad Gateway",
                                    Some("kerberos-auth-failed"),
                                );
                                self.log_error(
                                    conn_id,
                                    req.method.as_str(),
                                    &req.target.authority(),
                                    502,
                                    &err.to_string(),
                                    started,
                                );
                                return Err(HopOutcome::Responded);
                            }
                        };
                        let mut token = step.token;
                        if let Err(err) = assert_not_ntlm_token(token.as_slice()) {
                            token.zeroize();
                            let _ = write_tcp_error_response(
                                client,
                                502,
                                "Bad Gateway",
                                Some("ntlm-blocked"),
                            );
                            self.log_error(
                                conn_id,
                                req.method.as_str(),
                                &req.target.authority(),
                                502,
                                &err.to_string(),
                                started,
                            );
                            return Err(HopOutcome::Responded);
                        }
                        let b64 = base64::encode_secret(token.as_slice());
                        token.zeroize();
                        auth_header_value = Some(b64);
                        used_auth = true;
                    }
                }
                continue;
            }

            // Authenticated response (any non-407 status, including 2xx, 3xx, 403, 404):
            // remember that this DNS proxy expects Kerberos preemptively.
            if used_auth && parsed_resp.status != 407 {
                self.auth_cache
                    .mark_requires_kerberos(proxy_host, proxy_port);
            }

            if is_connect && (200..300).contains(&parsed_resp.status) {
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .is_err()
                {
                    return Err(HopOutcome::Responded);
                }
                let client_clone = match client.try_clone() {
                    Ok(c) => c,
                    Err(_) => return Err(HopOutcome::Responded),
                };
                let stats = splice_bidirectional(
                    client_clone,
                    upstream,
                    client_leftover,
                    &resp_leftover,
                    self.config.idle_tunnel_timeout,
                    &self.shutdown,
                )
                .unwrap_or_default();

                self.log_transaction(
                    conn_id,
                    req,
                    &hop_label,
                    &spn_host_for_log,
                    parsed_resp.status,
                    stats.bytes_client_to_upstream,
                    stats.bytes_upstream_to_client,
                    started,
                );
                return Ok(());
            }

            // Plain HTTP response or non-2xx CONNECT error (e.g., 403 URLBlocked): relay cleanly
            // and NEVER fall back to DIRECT.
            match relay_http_response(
                client,
                &mut upstream,
                &parsed_resp,
                &resp_leftover,
                &req.version,
            ) {
                Ok(bytes_out) => {
                    self.log_transaction(
                        conn_id,
                        req,
                        &hop_label,
                        &spn_host_for_log,
                        parsed_resp.status,
                        bytes_in,
                        bytes_out,
                        started,
                    );
                    graceful_shutdown_client(client);
                    return Ok(());
                }
                Err(err) => {
                    self.log_error(
                        conn_id,
                        req.method.as_str(),
                        &req.target.authority(),
                        parsed_resp.status,
                        &format!("response-body-relay-failed: {err}"),
                        started,
                    );
                    return Err(HopOutcome::Responded);
                }
            }
        }
    }

    fn init_kerberos_session(
        &self,
        conn_id: u64,
        client: &mut TcpStream,
        proxy_host: &str,
        hop_label: &str,
        req: &ParsedRequest,
        started: Instant,
    ) -> Result<(String, Box<dyn AuthSession>, pacgate_secret::SecretString), ()> {
        let canon_host = match self.cname_cache.canonicalize(proxy_host) {
            Ok(CanonicalHost::DnsName(name)) => name,
            Ok(CanonicalHost::LiteralIp(ip)) => {
                let err = AuthError::LiteralIpAuthUnsupported { ip: ip.to_string() };
                let _ = write_tcp_error_response(
                    client,
                    502,
                    "Bad Gateway",
                    Some("literal-ip-auth-unsupported"),
                );
                self.log_error(
                    conn_id,
                    req.method.as_str(),
                    &req.target.authority(),
                    502,
                    &err.to_string(),
                    started,
                );
                return Err(());
            }
            Err(err) => {
                let _ =
                    write_tcp_error_response(client, 502, "Bad Gateway", Some("dns-cname-failed"));
                self.log_error(
                    conn_id,
                    req.method.as_str(),
                    &req.target.authority(),
                    502,
                    &err.to_string(),
                    started,
                );
                return Err(());
            }
        };

        // Optional post-CNAME proxy pinning check (ANSSI-PA-066 R31: catches CNAME redirection out
        // of an allowed suffix before SSPI is ever invoked).
        if !self.config.allowed_proxies.is_empty()
            && !is_proxy_allowed(&canon_host, &self.config.allowed_proxies)
        {
            let _ = write_tcp_error_response(client, 403, "Forbidden", Some("proxy-not-allowed"));
            self.logger.log(
                LogLevel::Warn,
                "proxy_pin_rejected_post_cname",
                &[
                    ("conn", &conn_id.to_string()),
                    ("proxy", hop_label),
                    ("cname", &canon_host),
                    ("target", &req.target.authority()),
                ],
            );
            return Err(());
        }

        let spn = format!("HTTP/{canon_host}");
        let mut sess = match self
            .auth
            .begin_session(&spn, AuthPackage::NegotiateKerberosOnly)
        {
            Ok(s) => s,
            Err(err) => {
                let _ = write_tcp_error_response(
                    client,
                    502,
                    "Bad Gateway",
                    Some("kerberos-auth-failed"),
                );
                self.log_error(
                    conn_id,
                    req.method.as_str(),
                    &req.target.authority(),
                    502,
                    &err.to_string(),
                    started,
                );
                return Err(());
            }
        };

        let step = match sess.next_token(None) {
            Ok(s) => s,
            Err(err) => {
                let _ = write_tcp_error_response(
                    client,
                    502,
                    "Bad Gateway",
                    Some("kerberos-auth-failed"),
                );
                self.log_error(
                    conn_id,
                    req.method.as_str(),
                    &req.target.authority(),
                    502,
                    &err.to_string(),
                    started,
                );
                return Err(());
            }
        };

        let mut token = step.token;
        if let Err(err) = assert_not_ntlm_token(token.as_slice()) {
            token.zeroize();
            let _ = write_tcp_error_response(client, 502, "Bad Gateway", Some("ntlm-blocked"));
            self.log_error(
                conn_id,
                req.method.as_str(),
                &req.target.authority(),
                502,
                &err.to_string(),
                started,
            );
            return Err(());
        }

        let b64 = base64::encode_secret(token.as_slice());
        token.zeroize();
        Ok((canon_host, sess, b64))
    }

    #[allow(clippy::too_many_arguments)]
    fn log_transaction(
        &self,
        conn_id: u64,
        req: &ParsedRequest,
        pac_decision: &str,
        spn_host: &str,
        status: u16,
        bytes_in: u64,
        bytes_out: u64,
        started: Instant,
    ) {
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let redacted_target = match &req.target {
            RequestTarget::Connect { .. } => req.target.authority(),
            RequestTarget::AbsoluteHttp { full_uri, .. } => redact_url_for_log(full_uri),
        };
        self.logger.log(
            LogLevel::Info,
            "proxy_request",
            &[
                ("conn", &conn_id.to_string()),
                ("method", req.method.as_str()),
                ("target", &redacted_target),
                ("pac", pac_decision),
                ("spn_host", spn_host),
                ("status", &status.to_string()),
                ("bytes_in", &bytes_in.to_string()),
                ("bytes_out", &bytes_out.to_string()),
                ("elapsed_ms", &elapsed_ms.to_string()),
            ],
        );
    }

    fn log_error(
        &self,
        conn_id: u64,
        method: &str,
        target: &str,
        status: u16,
        err: &str,
        started: Instant,
    ) {
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let level = if status >= 500 {
            LogLevel::Warn
        } else {
            LogLevel::Info
        };
        self.logger.log(
            level,
            "proxy_error",
            &[
                ("conn", &conn_id.to_string()),
                ("method", method),
                ("target", &redact_url_for_log(target)),
                ("status", &status.to_string()),
                ("err", err),
                ("elapsed_ms", &elapsed_ms.to_string()),
            ],
        );
    }
}

enum HopOutcome {
    ConnectFailed(String),
    Responded,
}

fn build_connect_request(
    authority: &str,
    client_headers: &[HttpHeader],
    negotiate_b64: Option<&str>,
    user_agent_mode: UserAgentMode,
) -> Vec<u8> {
    let user_agent = match user_agent_mode {
        UserAgentMode::Forward => client_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("user-agent"))
            .map(|h| h.value.as_slice())
            .filter(|v| !v.is_empty()),
        UserAgentMode::Curl => Some(DEFAULT_CURL_USER_AGENT.as_bytes()),
    };

    let mut out = Vec::with_capacity(
        256 + user_agent.map_or(0, |v| v.len().saturating_add(14))
            + negotiate_b64.map_or(0, str::len),
    );
    let _ = write!(
        out,
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(ua) = user_agent {
        out.extend_from_slice(b"User-Agent: ");
        out.extend_from_slice(ua);
        out.extend_from_slice(b"\r\n");
    }
    if let Some(b64) = negotiate_b64 {
        let _ = write!(out, "Proxy-Authorization: Negotiate {b64}\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

const MAX_INTERIM_RESPONSES: usize = 8;
const UPLOAD_POLL_TIMEOUT: Duration = Duration::from_millis(100);

fn has_expect_100_continue(headers: &[HttpHeader]) -> bool {
    headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("expect")
            && h.value_str()
                .is_some_and(|v| v.to_ascii_lowercase().contains("100-continue"))
    })
}

/// Reads upstream response head(s), forwarding any informational `1xx` responses
/// (such as `100 Continue` or `103 Early Hints`) to `client` while preserving leftover
/// bytes, until a final `>= 200` response arrives.
fn read_final_response_head<R: Read>(
    upstream: &mut R,
    client: &mut TcpStream,
    max_header_bytes: usize,
    req_method: HttpMethod,
    is_connect: bool,
) -> Result<(ParsedResponse, Vec<u8>), ParseError> {
    let mut carry: Vec<u8> = Vec::new();
    for _ in 0..=MAX_INTERIM_RESPONSES {
        let head_read = if carry.is_empty() {
            read_head(upstream, max_header_bytes)?
        } else {
            let mut prefixed = PrefixedReader::new(&carry, upstream);
            read_head(&mut prefixed, max_header_bytes)?
        };
        let parsed = parse_response_head(&head_read.head, req_method, is_connect)?;
        if (100..200).contains(&parsed.status) && parsed.status != 101 {
            // Forward interim 1xx response head immediately so Expect: 100-continue clients proceed.
            let mut interim = Vec::with_capacity(head_read.head.len());
            let _ = write!(
                interim,
                "{} {} {}\r\n",
                parsed.version, parsed.status, parsed.reason
            );
            for h in strip_hop_by_hop_headers(&parsed.headers) {
                interim.extend_from_slice(h.name.as_bytes());
                interim.extend_from_slice(b": ");
                interim.extend_from_slice(&h.value);
                interim.extend_from_slice(b"\r\n");
            }
            interim.extend_from_slice(b"\r\n");
            let _ = client.write_all(&interim);
            let _ = client.flush();
            carry = head_read.leftover;
            continue;
        }
        return Ok((parsed, head_read.leftover));
    }
    Err(ParseError::MalformedStartLine)
}

/// Concurrently streams an unbuffered client request body to `upstream` while monitoring
/// `upstream` for interim `1xx` responses (e.g. `100 Continue`) or early final responses
/// (e.g. an immediate `407` before the proxy finishes reading a large upload).
///
/// While request body bytes are actively flowing, upstream response reads do not time out
/// on `handshake_timeout`; `handshake_timeout` is enforced as an idle timeout during the
/// upload and as the response-wait timeout once the upload finishes.
#[allow(clippy::too_many_arguments)]
fn stream_upload_and_read_final_response(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    client_leftover: &[u8],
    framing: BodyFraming,
    req_method: HttpMethod,
    is_connect: bool,
    max_header_bytes: usize,
    handshake_timeout: Duration,
    head_len: u64,
) -> Result<(u64, ParsedResponse, Vec<u8>), (&'static str, String)> {
    use std::sync::atomic::{AtomicU64, Ordering};

    let mut client_reader = client
        .try_clone()
        .map_err(|e| ("body-relay-failed", e.to_string()))?;
    let mut upstream_writer = upstream
        .try_clone()
        .map_err(|e| ("body-relay-failed", e.to_string()))?;

    let started = Instant::now();
    let stop_upload = AtomicBool::new(false);
    let upload_done = AtomicBool::new(false);
    let last_activity_ms = AtomicU64::new(0);
    let poll_timeout = UPLOAD_POLL_TIMEOUT
        .min(handshake_timeout)
        .max(Duration::from_millis(10));
    let _ = client_reader.set_read_timeout(Some(poll_timeout));
    let _ = upstream_writer.set_write_timeout(Some(handshake_timeout));
    let _ = upstream.set_read_timeout(Some(poll_timeout));

    let (upload_res, resp_res) = std::thread::scope(|s| {
        let stop_ref = &stop_upload;
        let done_ref = &upload_done;
        let activity_ref = &last_activity_ms;
        let uploader = s.spawn(move || {
            let mut cancel_reader = CancellableReader {
                inner: &mut client_reader,
                stop: stop_ref,
                last_activity_ms: activity_ref,
                started,
                idle_timeout: handshake_timeout,
                idle_deadline: Instant::now() + handshake_timeout,
            };
            let res = match framing {
                BodyFraming::None | BodyFraming::UntilEof => Ok(0u64),
                BodyFraming::ContentLength(len) => copy_exact_bytes(
                    &mut cancel_reader,
                    client_leftover,
                    &mut upstream_writer,
                    len,
                ),
                BodyFraming::Chunked => relay_chunked_body(
                    &mut cancel_reader,
                    client_leftover,
                    &mut upstream_writer,
                    None,
                    false,
                ),
            };
            done_ref.store(true, Ordering::SeqCst);
            res
        });

        let mut upstream_reader = UploadAwareReader {
            inner: upstream,
            upload_done: &upload_done,
            last_activity_ms: &last_activity_ms,
            started,
            idle_timeout: handshake_timeout,
            post_upload_deadline: None,
        };
        let resp_res = read_final_response_head(
            &mut upstream_reader,
            client,
            max_header_bytes,
            req_method,
            is_connect,
        );
        // Once a final response head arrives (especially an early 407 or error), signal the
        // uploader thread to exit cleanly; if it is still blocked writing to upstream, shut
        // down the upstream write-half so it unblocks immediately.
        stop_upload.store(true, Ordering::SeqCst);
        if !upload_done.load(Ordering::SeqCst) {
            let _ = upstream.shutdown(Shutdown::Write);
        }
        let upload_res = uploader
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("request body upload worker panicked")));
        (upload_res, resp_res)
    });

    // Restore original socket read timeouts after scoped upload completes.
    let _ = client.set_read_timeout(Some(handshake_timeout));
    let _ = upstream.set_read_timeout(Some(handshake_timeout));

    match resp_res {
        Ok((parsed, leftover)) => {
            let body_bytes = upload_res.unwrap_or(0);
            Ok((head_len.saturating_add(body_bytes), parsed, leftover))
        }
        Err(resp_err) => {
            if let Err(upload_err) = upload_res {
                Err(("body-relay-failed", upload_err.to_string()))
            } else {
                Err(("upstream-bad-response", resp_err.to_string()))
            }
        }
    }
}

/// Reader wrapper that polls a cancellation flag on short read timeouts and resets its
/// idle deadline as client upload bytes arrive.
struct CancellableReader<'a> {
    inner: &'a mut TcpStream,
    stop: &'a AtomicBool,
    last_activity_ms: &'a std::sync::atomic::AtomicU64,
    started: Instant,
    idle_timeout: Duration,
    idle_deadline: Instant,
}

impl Read for CancellableReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::sync::atomic::Ordering;

        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "upload cancelled by early upstream response",
                ));
            }
            match self.inner.read(buf) {
                Ok(n) => {
                    if n > 0 {
                        let now = Instant::now();
                        self.idle_deadline = now + self.idle_timeout;
                        let elapsed_ms =
                            u64::try_from(now.saturating_duration_since(self.started).as_millis())
                                .unwrap_or(u64::MAX);
                        self.last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
                    }
                    return Ok(n);
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut =>
                {
                    if Instant::now() >= self.idle_deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "client body read timeout",
                        ));
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

/// Upstream response reader that stays alive while the concurrent request body upload is
/// actively making progress, enforcing `idle_timeout` only on upload stalls or after the
/// upload completes.
struct UploadAwareReader<'a> {
    inner: &'a mut TcpStream,
    upload_done: &'a AtomicBool,
    last_activity_ms: &'a std::sync::atomic::AtomicU64,
    started: Instant,
    idle_timeout: Duration,
    post_upload_deadline: Option<Instant>,
}

impl Read for UploadAwareReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::sync::atomic::Ordering;

        loop {
            match self.inner.read(buf) {
                Ok(n) => {
                    if n > 0 {
                        let now = Instant::now();
                        let elapsed_ms =
                            u64::try_from(now.saturating_duration_since(self.started).as_millis())
                                .unwrap_or(u64::MAX);
                        self.last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
                        if self.post_upload_deadline.is_some() {
                            self.post_upload_deadline = Some(now + self.idle_timeout);
                        }
                    }
                    return Ok(n);
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut =>
                {
                    let now = Instant::now();
                    if self.upload_done.load(Ordering::SeqCst) {
                        let deadline = *self
                            .post_upload_deadline
                            .get_or_insert_with(|| now + self.idle_timeout);
                        if now >= deadline {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "upstream response timeout after upload",
                            ));
                        }
                    } else {
                        let now_ms =
                            u64::try_from(now.saturating_duration_since(self.started).as_millis())
                                .unwrap_or(u64::MAX);
                        let last_ms = self.last_activity_ms.load(Ordering::Relaxed);
                        let idle_ms = now_ms.saturating_sub(last_ms);
                        let cap_ms =
                            u64::try_from(self.idle_timeout.as_millis()).unwrap_or(u64::MAX);
                        if idle_ms >= cap_ms {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "upload stalled before upstream response",
                            ));
                        }
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

fn build_plain_http_request_head(
    req: &ParsedRequest,
    request_target: &str,
    negotiate_b64: Option<&str>,
    keep_alive_for_auth: bool,
    user_agent_mode: UserAgentMode,
) -> Vec<u8> {
    let cleaned = strip_hop_by_hop_headers(&req.headers);
    let mut out = Vec::with_capacity(512 + negotiate_b64.map_or(0, str::len));
    let _ = write!(
        out,
        "{} {} HTTP/1.1\r\n",
        req.method.as_str(),
        request_target
    );
    // Always regenerate Host strictly from req.target (discarding any mismatched incoming Host
    // header so absolute-form -> origin-form rewriting cannot route to the wrong virtual host).
    let host_hdr = if req.target.port() == 80 {
        format_host_for_authority(req.target.host())
    } else {
        req.target.authority()
    };
    let _ = write!(out, "Host: {host_hdr}\r\n");

    let override_ua = user_agent_mode == UserAgentMode::Curl;
    for h in cleaned {
        if h.name.eq_ignore_ascii_case("host") {
            continue;
        }
        if override_ua && h.name.eq_ignore_ascii_case("user-agent") {
            continue;
        }
        out.extend_from_slice(h.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(&h.value);
        out.extend_from_slice(b"\r\n");
    }
    if override_ua {
        let _ = write!(out, "User-Agent: {DEFAULT_CURL_USER_AGENT}\r\n");
    }
    if let Some(b64) = negotiate_b64 {
        let _ = write!(out, "Proxy-Authorization: Negotiate {b64}\r\n");
    }
    if keep_alive_for_auth {
        out.extend_from_slice(b"Proxy-Connection: Keep-Alive\r\n\r\n");
    } else {
        out.extend_from_slice(b"Connection: close\r\n\r\n");
    }
    out
}

fn maybe_buffer_small_request_body(
    client: &mut TcpStream,
    leftover: &mut Vec<u8>,
    framing: BodyFraming,
    max_cold_replay: usize,
) -> io::Result<Option<Vec<u8>>> {
    let BodyFraming::ContentLength(len_u64) = framing else {
        return Ok(None);
    };
    let Ok(len) = usize::try_from(len_u64) else {
        return Ok(None);
    };
    if len == 0 || len > max_cold_replay {
        return Ok(None);
    }

    let mut body = Vec::with_capacity(len);
    let take_from_leftover = leftover.len().min(len);
    if take_from_leftover > 0 {
        let tail = leftover.split_off(take_from_leftover);
        body.extend_from_slice(leftover);
        *leftover = tail;
    }

    let mut remaining = len.saturating_sub(body.len());
    let mut chunk = [0u8; 4096];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let Some(slice) = chunk.get_mut(..want) else {
            break;
        };
        let n = match client.read(slice) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated client request body",
                ));
            }
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if let Some(bytes) = slice.get(..n) {
            body.extend_from_slice(bytes);
        }
        remaining = remaining.saturating_sub(n);
    }
    Ok(Some(body))
}

fn forward_request_body(
    client: &mut TcpStream,
    leftover: &[u8],
    buffered_body: Option<&[u8]>,
    framing: BodyFraming,
    upstream: &mut TcpStream,
) -> io::Result<u64> {
    if let Some(body) = buffered_body {
        upstream.write_all(body)?;
        return Ok(body.len() as u64);
    }

    match framing {
        BodyFraming::None => Ok(0),
        BodyFraming::ContentLength(len) => copy_exact_bytes(client, leftover, upstream, len),
        BodyFraming::Chunked => relay_chunked_body(client, leftover, upstream, None, false),
        BodyFraming::UntilEof => Ok(0),
    }
}

fn relay_http_response(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    resp: &ParsedResponse,
    leftover: &[u8],
    client_version: &str,
) -> io::Result<u64> {
    let client_is_http10 = client_version.eq_ignore_ascii_case("HTTP/1.0");
    let dechunk_for_http10 = client_is_http10 && matches!(resp.framing, BodyFraming::Chunked);
    let chunk_until_eof_for_http11 =
        !client_is_http10 && matches!(resp.framing, BodyFraming::UntilEof);

    let out_version = if client_is_http10 {
        "HTTP/1.0"
    } else if chunk_until_eof_for_http11 {
        "HTTP/1.1"
    } else {
        resp.version.as_str()
    };

    let mut head_out = Vec::with_capacity(512);
    let _ = write!(
        head_out,
        "{} {} {}\r\n",
        out_version, resp.status, resp.reason
    );
    for h in strip_hop_by_hop_headers(&resp.headers) {
        if (dechunk_for_http10 || chunk_until_eof_for_http11)
            && h.name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        head_out.extend_from_slice(h.name.as_bytes());
        head_out.extend_from_slice(b": ");
        head_out.extend_from_slice(&h.value);
        head_out.extend_from_slice(b"\r\n");
    }
    if chunk_until_eof_for_http11 {
        head_out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    head_out.extend_from_slice(b"Connection: close\r\n\r\n");
    client.write_all(&head_out)?;

    let body_bytes = match resp.framing {
        BodyFraming::None => 0,
        BodyFraming::ContentLength(len) => copy_exact_bytes(upstream, leftover, client, len)?,
        BodyFraming::Chunked => {
            relay_chunked_body(upstream, leftover, client, None, dechunk_for_http10)?
        }
        BodyFraming::UntilEof if chunk_until_eof_for_http11 => {
            copy_until_eof_chunked(upstream, leftover, client)?
        }
        BodyFraming::UntilEof => copy_until_eof(upstream, leftover, client)?,
    };
    Ok((head_out.len() as u64).saturating_add(body_bytes))
}

const MAX_407_DRAIN_BYTES: u64 = 256 * 1024;

fn drain_response_body(
    upstream: &mut TcpStream,
    resp: &ParsedResponse,
    leftover: &[u8],
) -> io::Result<()> {
    let mut sink = io::sink();
    match resp.framing {
        BodyFraming::None | BodyFraming::UntilEof => Ok(()),
        BodyFraming::ContentLength(len) if len > MAX_407_DRAIN_BYTES => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "407 response body exceeds drain cap",
        )),
        BodyFraming::ContentLength(len) => {
            let _ = copy_exact_bytes(upstream, leftover, &mut sink, len)?;
            Ok(())
        }
        BodyFraming::Chunked => {
            let _ = relay_chunked_body(
                upstream,
                leftover,
                &mut sink,
                Some(MAX_407_DRAIN_BYTES),
                false,
            )?;
            Ok(())
        }
    }
}

fn copy_exact_bytes<R: Read, W: Write>(
    reader: &mut R,
    leftover: &[u8],
    writer: &mut W,
    mut remaining: u64,
) -> io::Result<u64> {
    let mut written: u64 = 0;
    if !leftover.is_empty() && remaining > 0 {
        let take = (leftover.len() as u64).min(remaining) as usize;
        if let Some(slice) = leftover.get(..take) {
            writer.write_all(slice)?;
            written = written.saturating_add(take as u64);
            remaining = remaining.saturating_sub(take as u64);
        }
    }

    let mut buf = [0u8; STREAM_BUF_BYTES];
    while remaining > 0 {
        let want = (buf.len() as u64).min(remaining) as usize;
        let Some(slice) = buf.get_mut(..want) else {
            break;
        };
        let n = match reader.read(slice) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated HTTP body",
                ));
            }
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if let Some(data) = slice.get(..n) {
            writer.write_all(data)?;
            written = written.saturating_add(n as u64);
            remaining = remaining.saturating_sub(n as u64);
        }
    }
    Ok(written)
}

fn copy_until_eof<R: Read, W: Write>(
    reader: &mut R,
    leftover: &[u8],
    writer: &mut W,
) -> io::Result<u64> {
    let mut written: u64 = 0;
    if !leftover.is_empty() {
        writer.write_all(leftover)?;
        written = written.saturating_add(leftover.len() as u64);
    }
    let mut buf = [0u8; STREAM_BUF_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(data) = buf.get(..n) {
                    writer.write_all(data)?;
                    written = written.saturating_add(n as u64);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(written)
}

/// Streams a close-delimited upstream body into HTTP/1.1 chunked encoding, emitting the
/// terminating `0\r\n\r\n` chunk ONLY when upstream reaches a clean EOF so timeouts or
/// resets are reliably detected as incomplete bodies by the HTTP/1.1 client.
fn copy_until_eof_chunked<R: Read, W: Write>(
    reader: &mut R,
    leftover: &[u8],
    writer: &mut W,
) -> io::Result<u64> {
    let mut written: u64 = 0;
    if !leftover.is_empty() {
        let hdr = format!("{:x}\r\n", leftover.len());
        writer.write_all(hdr.as_bytes())?;
        writer.write_all(leftover)?;
        writer.write_all(b"\r\n")?;
        written = written
            .saturating_add(hdr.len() as u64)
            .saturating_add(leftover.len() as u64)
            .saturating_add(2);
    }
    let mut buf = [0u8; STREAM_BUF_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => {
                writer.write_all(b"0\r\n\r\n")?;
                written = written.saturating_add(5);
                break;
            }
            Ok(n) => {
                if let Some(data) = buf.get(..n) {
                    let hdr = format!("{n:x}\r\n");
                    writer.write_all(hdr.as_bytes())?;
                    writer.write_all(data)?;
                    writer.write_all(b"\r\n")?;
                    written = written
                        .saturating_add(hdr.len() as u64)
                        .saturating_add(n as u64)
                        .saturating_add(2);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(written)
}

/// Streams an HTTP/1.1 `Transfer-Encoding: chunked` body while validating chunk framing
/// and enforcing an optional incremental `max_bytes` budget during consumption.
/// When `dechunk` is `true`, strips chunk framing/trailers and writes raw payload bytes
/// (used for HTTP/1.0 clients).
fn relay_chunked_body<R: Read, W: Write>(
    reader: &mut R,
    leftover: &[u8],
    writer: &mut W,
    max_bytes: Option<u64>,
    dechunk: bool,
) -> io::Result<u64> {
    let mut chained = PrefixedReader::new(leftover, reader);
    let mut total: u64 = 0;

    loop {
        let size_line = read_crlf_line(&mut chained, MAX_CHUNK_LINE_BYTES)?;
        let size_str = std::str::from_utf8(&size_line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 chunk size"))?;
        let hex_part = size_str
            .strip_suffix("\r\n")
            .unwrap_or(size_str)
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk size header",
            ));
        }
        let chunk_len = u64::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;

        total = total.saturating_add(size_line.len() as u64);
        if let Some(cap) = max_bytes
            && (total > cap || chunk_len > cap.saturating_sub(total))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked body exceeds byte cap",
            ));
        }
        if !dechunk {
            writer.write_all(&size_line)?;
        }

        if chunk_len == 0 {
            // Read optional trailers until empty CRLF line (bounded).
            let mut trailer_bytes: usize = 0;
            loop {
                let line = read_crlf_line(&mut chained, MAX_CHUNK_LINE_BYTES)?;
                trailer_bytes = trailer_bytes.saturating_add(line.len());
                if trailer_bytes > MAX_TRAILER_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk trailers too large",
                    ));
                }
                total = total.saturating_add(line.len() as u64);
                if let Some(cap) = max_bytes
                    && total > cap
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunked body exceeds byte cap",
                    ));
                }
                if !dechunk {
                    writer.write_all(&line)?;
                }
                if line == b"\r\n" {
                    break;
                }
            }
            break;
        }

        let copied = copy_exact_bytes(&mut chained, &[], writer, chunk_len)?;
        total = total.saturating_add(copied);

        let mut crlf = [0u8; 2];
        chained.read_exact(&mut crlf)?;
        if crlf != *b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        total = total.saturating_add(2);
        if let Some(cap) = max_bytes
            && total > cap
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked body exceeds byte cap",
            ));
        }
        if !dechunk {
            writer.write_all(&crlf)?;
        }
    }

    Ok(total)
}

fn read_crlf_line<R: Read>(reader: &mut R, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while line.len() < max_bytes {
        match reader.read(&mut byte) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF in chunked line",
                ));
            }
            Ok(_) => {
                if let Some(&b) = byte.first() {
                    line.push(b);
                }
                if line.ends_with(b"\r\n") {
                    return Ok(line);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "chunk line exceeds maximum length",
    ))
}

struct PrefixedReader<'a, R: Read> {
    prefix: &'a [u8],
    pos: usize,
    inner: &'a mut R,
}

impl<'a, R: Read> PrefixedReader<'a, R> {
    fn new(prefix: &'a [u8], inner: &'a mut R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: Read> Read for PrefixedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(rem) = self.prefix.get(self.pos..)
            && !rem.is_empty()
        {
            let take = rem.len().min(buf.len());
            if let (Some(src), Some(dst)) = (rem.get(..take), buf.get_mut(..take)) {
                dst.copy_from_slice(src);
                self.pos = self.pos.saturating_add(take);
                return Ok(take);
            }
        }
        self.inner.read(buf)
    }
}

/// Writes a minimal, secret-free HTTP/1.1 error response with `Connection: close`.
pub fn write_error_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    proxy_error: Option<&str>,
) -> io::Result<()> {
    let body = format!("{status} {reason}\n");
    let mut out = String::with_capacity(160);
    out.push_str(&format!("HTTP/1.1 {status} {reason}\r\n"));
    out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    if let Some(code) = proxy_error {
        out.push_str(&format!("X-Proxy-Error: {code}\r\n"));
    }
    out.push_str("Connection: close\r\n\r\n");
    out.push_str(&body);
    writer.write_all(out.as_bytes())
}

/// Writes an HTTP/1.1 error response to a client `TcpStream` and performs an RFC 9112 §9.6
/// graceful write-half shutdown plus bounded receive drain so unread client request bytes
/// do not trigger a kernel TCP RST that clobbers the unread error response.
pub fn write_tcp_error_response(
    client: &mut TcpStream,
    status: u16,
    reason: &str,
    proxy_error: Option<&str>,
) -> io::Result<()> {
    let res = write_error_response(client, status, reason, proxy_error);
    graceful_shutdown_client(client);
    res
}

fn graceful_shutdown_client(client: &mut TcpStream) {
    let _ = client.flush();
    let _ = client.shutdown(Shutdown::Write);
    let _ = client.set_read_timeout(Some(Duration::from_millis(50)));
    let mut drain = [0u8; 4096];
    let mut drained = 0usize;
    while drained < 65_536 {
        match client.read(&mut drain) {
            Ok(0) => break,
            Ok(n) => drained = drained.saturating_add(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

#[allow(dead_code)]
fn _assert_headers_type(_: &[HttpHeader]) {}
