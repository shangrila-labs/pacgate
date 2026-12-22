// SPDX-License-Identifier: Apache-2.0

//! End-to-end loopback integration tests exercising `ProxyServer` + `ProxyEngine` with
//! mock WinHTTP PAC, forward CNAME DNS, Kerberos SSPI, and real loopback TCP upstream mocks.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use pacgate_core::error::{AuthError, DnsError, PacError};
use pacgate_core::http::read_head;
use pacgate_core::log::{LogLevel, LogSink, Logger, MemorySink};
use pacgate_core::policy::{OffVpnPolicy, ProxyConfig};
use pacgate_core::proxy_pin::parse_proxy_pin_list;
use pacgate_core::router::ProxyEngine;
use pacgate_core::server::ProxyServer;
use pacgate_core::traits::{
    AuthPackage, AuthSession, AuthStep, CnameResolver, Dialer, IeProxySnapshot, KerberosAuth,
    PacResolution, PacResolver, PacSource, ProxyHop,
};
use pacgate_secret::SecretBytes;

struct SharedMemorySink(Arc<MemorySink>);

impl LogSink for SharedMemorySink {
    fn write_line(&self, line: &str) {
        self.0.write_line(line);
    }
}

struct MapDialer {
    routes: HashMap<(String, u16), SocketAddr>,
}

impl MapDialer {
    fn new(pairs: &[(&str, u16, SocketAddr)]) -> Self {
        let mut routes = HashMap::new();
        for (host, port, addr) in pairs {
            routes.insert(((*host).to_ascii_lowercase(), *port), *addr);
        }
        Self { routes }
    }
}

impl Dialer for MapDialer {
    fn connect(&self, host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(&addr) = self.routes.get(&key) {
            return TcpStream::connect_timeout(&addr, timeout);
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("no mock route for {host}:{port}"),
        ))
    }
}

struct MockPac {
    result: Result<Vec<ProxyHop>, PacError>,
}

impl PacResolver for MockPac {
    fn resolve(&self, _target_url: &str, _force_refresh: bool) -> Result<PacResolution, PacError> {
        match &self.result {
            Ok(hops) => Ok(PacResolution {
                hops: hops.clone(),
                source: PacSource::PacScript,
            }),
            Err(err) => Err(err.clone()),
        }
    }

    fn describe_config(&self) -> Result<IeProxySnapshot, PacError> {
        Ok(IeProxySnapshot {
            auto_detect: false,
            auto_config_url: Some("http://proxy.example/pac".to_owned()),
            static_proxy: None,
            static_bypass: None,
        })
    }
}

struct MockDns {
    cnames: HashMap<String, String>,
    calls: Arc<AtomicUsize>,
}

impl MockDns {
    fn new(pairs: &[(&str, &str)], calls: Arc<AtomicUsize>) -> Self {
        let mut cnames = HashMap::new();
        for (k, v) in pairs {
            cnames.insert((*k).to_ascii_lowercase(), (*v).to_owned());
        }
        Self { cnames, calls }
    }
}

impl CnameResolver for MockDns {
    fn resolve_cname_step(&self, host: &str) -> Result<Option<String>, DnsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.cnames.get(&host.to_ascii_lowercase()).cloned())
    }
}

#[derive(Clone)]
enum MockAuthMode {
    ValidSpnego { tokens: Vec<Vec<u8>> },
    NtlmPoisoned,
    NoCredentials,
}

struct MockAuth {
    mode: MockAuthMode,
    calls: Arc<AtomicUsize>,
    spns: Arc<Mutex<Vec<String>>>,
}

struct MockSession {
    mode: MockAuthMode,
    spn: String,
    step: usize,
}

impl AuthSession for MockSession {
    fn next_token(&mut self, _server_challenge: Option<&[u8]>) -> Result<AuthStep, AuthError> {
        match &self.mode {
            MockAuthMode::NoCredentials => Err(AuthError::NoCredentials {
                spn: self.spn.clone(),
                code: 0x8009_030e,
            }),
            MockAuthMode::NtlmPoisoned => {
                // Inject raw NTLMSSP bytes to prove safe-core guard blocks transmission.
                Ok(AuthStep {
                    token: SecretBytes::new(b"NTLMSSP\0\x01\x00\x00\x00".to_vec()),
                    continue_needed: false,
                })
            }
            MockAuthMode::ValidSpnego { tokens } => {
                let idx = self.step.min(tokens.len().saturating_sub(1));
                let tok = tokens[idx].clone();
                self.step += 1;
                Ok(AuthStep {
                    token: SecretBytes::new(tok),
                    continue_needed: self.step < tokens.len(),
                })
            }
        }
    }
}

impl KerberosAuth for MockAuth {
    fn begin_session(
        &self,
        spn: &str,
        package: AuthPackage,
    ) -> Result<Box<dyn AuthSession>, AuthError> {
        assert_eq!(package, AuthPackage::NegotiateKerberosOnly);
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.spns.lock().unwrap().push(spn.to_owned());
        Ok(Box::new(MockSession {
            mode: self.mode.clone(),
            spn: spn.to_owned(),
            step: 0,
        }))
    }
}

fn synthetic_spnego_kerberos_token(tag: &[u8]) -> Vec<u8> {
    let mut tok = vec![0x60, 0x40];
    // SPNEGO OID + Kerberos V5 OID
    tok.extend_from_slice(&[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]);
    tok.extend_from_slice(&[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
    ]);
    tok.extend_from_slice(tag);
    tok
}

struct RunningProxy {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    logs: Arc<MemorySink>,
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn start_test_proxy<P: PacResolver + 'static>(
    config: ProxyConfig,
    pac: P,
    dns: MockDns,
    auth: MockAuth,
    dialer: MapDialer,
) -> RunningProxy {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback");
    let addr = listener.local_addr().expect("local addr");
    let shutdown = Arc::new(AtomicBool::new(false));
    let logs = Arc::new(MemorySink::default());
    let logger = Arc::new(Logger::new(
        LogLevel::Debug,
        Box::new(SharedMemorySink(Arc::clone(&logs))),
    ));
    let engine = ProxyEngine::with_dialer(
        config,
        pac,
        dns,
        auth,
        Box::new(dialer),
        logger,
        Arc::clone(&shutdown),
    );
    let server = ProxyServer::from_listener(listener, engine).expect("server from listener");
    let handle = thread::spawn(move || {
        let _ = server.serve();
    });
    RunningProxy {
        addr,
        shutdown,
        handle: Some(handle),
        logs,
    }
}

fn send_raw_and_read_all(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream.write_all(req).expect("write req");
    let mut out = Vec::new();
    stream.read_to_end(&mut out).expect("read resp");
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn unauthenticated_dns_proxy_succeeds_in_one_rtt_without_sspi() {
    let mock_upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_addr = mock_upstream.local_addr().unwrap();

    let upstream_thread = thread::spawn(move || {
        let (mut s, _) = mock_upstream.accept().unwrap();
        let head = read_head(&mut s, 8192).unwrap();
        let head_str = String::from_utf8_lossy(&head.head);
        assert!(head_str.starts_with("CONNECT github.com:443 HTTP/1.1\r\n"));
        assert!(!head_str.contains("Proxy-Authorization:"));
        s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
        let mut payload = [0u8; 5];
        s.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"hello");
        s.write_all(b"world").unwrap();
        let _ = s.shutdown(Shutdown::Write);
    });

    let dns_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let spns = Arc::new(Mutex::new(Vec::new()));

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "open-proxy.corp.local".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::clone(&dns_calls)),
        MockAuth {
            mode: MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"unused")],
            },
            calls: Arc::clone(&auth_calls),
            spns,
        },
        MapDialer::new(&[("open-proxy.corp.local", 8080, mock_addr)]),
    );

    let mut client = TcpStream::connect(proxy.addr).unwrap();
    client
        .write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
        .unwrap();
    let head = read_head(&mut client, 4096).unwrap();
    assert!(String::from_utf8_lossy(&head.head).starts_with("HTTP/1.1 200"));
    client.write_all(b"hello").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut body = head.leftover;
    client.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"world");

    upstream_thread.join().unwrap();
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
    assert_eq!(dns_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn literal_ipv4_ader_proxy_skips_dns_and_sspi_and_rejects_407_without_direct_fallback() {
    let mock_open = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_open_addr = mock_open.local_addr().unwrap();
    let t_open = thread::spawn(move || {
        let (mut s, _) = mock_open.accept().unwrap();
        let head = read_head(&mut s, 8192).unwrap();
        assert!(!String::from_utf8_lossy(&head.head).contains("Proxy-Authorization:"));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nader")
            .unwrap();
    });

    let dns_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let spns = Arc::new(Mutex::new(Vec::new()));

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "161.48.11.181".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::clone(&dns_calls)),
        MockAuth {
            mode: MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"unused")],
            },
            calls: Arc::clone(&auth_calls),
            spns: Arc::clone(&spns),
        },
        MapDialer::new(&[("161.48.11.181", 8080, mock_open_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"GET http://service.i2/status HTTP/1.1\r\nHost: service.i2\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp.ends_with("ader"));
    t_open.join().unwrap();
    assert_eq!(dns_calls.load(Ordering::SeqCst), 0);
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // Now test a literal IPv4 proxy returning 407 with DIRECT behind it: must fail 502, NEVER DIRECT!
    let mock_407 = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_407_addr = mock_407.local_addr().unwrap();
    let direct_touched = Arc::new(AtomicBool::new(false));
    let direct_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let direct_addr = direct_listener.local_addr().unwrap();
    let t_407 = thread::spawn(move || {
        let (mut s, _) = mock_407.accept().unwrap();
        let _ = read_head(&mut s, 8192).unwrap();
        s.write_all(
            b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
    });

    let proxy2 = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![
                ProxyHop::HttpProxy {
                    host: "161.48.20.167".to_owned(),
                    port: 8080,
                },
                ProxyHop::Direct,
            ]),
        },
        MockDns::new(&[], Arc::clone(&dns_calls)),
        MockAuth {
            mode: MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"unused")],
            },
            calls: Arc::clone(&auth_calls),
            spns,
        },
        MapDialer::new(&[
            ("161.48.20.167", 8080, mock_407_addr),
            ("service.i2", 80, direct_addr),
        ]),
    );

    let resp2 = send_raw_and_read_all(
        proxy2.addr,
        b"GET http://service.i2/status HTTP/1.1\r\nHost: service.i2\r\n\r\n",
    );
    assert!(resp2.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
    assert!(resp2.contains("X-Proxy-Error: literal-ip-auth-unsupported"));
    t_407.join().unwrap();
    direct_listener.set_nonblocking(true).unwrap();
    if direct_listener.accept().is_ok() {
        direct_touched.store(true, Ordering::SeqCst);
    }
    assert!(!direct_touched.load(Ordering::SeqCst));
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn reactive_407_cname_canonicalization_caches_preemptive_kerberos_for_subsequent_requests() {
    let mock_swg = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_swg_addr = mock_swg.local_addr().unwrap();

    let upstream_thread = thread::spawn(move || {
        // Connection 1 (cold): expects NO Proxy-Authorization first, replies 407 Negotiate,
        // then expects Proxy-Authorization: Negotiate on same keep-alive socket and replies 200.
        let (mut s1, _) = mock_swg.accept().unwrap();
        let h1 = read_head(&mut s1, 8192).unwrap();
        let s1_first = String::from_utf8_lossy(&h1.head);
        assert!(!s1_first.contains("Proxy-Authorization:"));
        s1.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: NTLM\r\nContent-Length: 4\r\n\r\nauth",
        )
        .unwrap();

        let h2 = read_head(&mut s1, 8192).unwrap();
        let s1_second = String::from_utf8_lossy(&h2.head);
        assert!(s1_second.contains("Proxy-Authorization: Negotiate "));
        s1.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
        let _ = s1.write_all(b"first-ok");
        let _ = s1.shutdown(Shutdown::Write);

        // Connection 2 (warm cache): MUST send Proxy-Authorization: Negotiate PREEMPTIVELY
        // on the very first request without a 407 round-trip!
        let (mut s2, _) = mock_swg.accept().unwrap();
        let h3 = read_head(&mut s2, 8192).unwrap();
        let s2_first = String::from_utf8_lossy(&h3.head);
        assert!(
            s2_first.contains("Proxy-Authorization: Negotiate "),
            "expected preemptive Negotiate on cached proxy, got: {s2_first}"
        );
        s2.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
        let _ = s2.write_all(b"second-ok");
        let _ = s2.shutdown(Shutdown::Write);
    });

    let dns_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let spns = Arc::new(Mutex::new(Vec::new()));

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "http-pbind.proxyvip.alize".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(
            &[("http-pbind.proxyvip.alize", "http.proxyvip.alize")],
            Arc::clone(&dns_calls),
        ),
        MockAuth {
            mode: MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"ticket-aes256")],
            },
            calls: Arc::clone(&auth_calls),
            spns: Arc::clone(&spns),
        },
        MapDialer::new(&[("http-pbind.proxyvip.alize", 8080, mock_swg_addr)]),
    );

    for expected in [b"first-ok".as_slice(), b"second-ok".as_slice()] {
        let mut cli = TcpStream::connect(proxy.addr).unwrap();
        cli.write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
            .unwrap();
        let head = read_head(&mut cli, 4096).unwrap();
        assert!(String::from_utf8_lossy(&head.head).starts_with("HTTP/1.1 200"));
        let _ = cli.shutdown(Shutdown::Write);
        let mut body = head.leftover;
        cli.read_to_end(&mut body).unwrap();
        assert_eq!(body.as_slice(), expected);
    }

    upstream_thread.join().unwrap();
    assert_eq!(auth_calls.load(Ordering::SeqCst), 2);
    let recorded_spns = spns.lock().unwrap().clone();
    assert_eq!(
        recorded_spns,
        vec!["HTTP/http.proxyvip.alize", "HTTP/http.proxyvip.alize"]
    );
    // Logs must never contain the Negotiate token bytes or Proxy-Authorization header.
    let all_logs = proxy.logs.lines().join("\n");
    assert!(!all_logs.contains("Proxy-Authorization"));
    assert!(!all_logs.contains("ticket-aes256"));
    assert!(all_logs.contains("spn_host=http.proxyvip.alize"));
}

#[test]
fn multi_leg_407_spnego_continuation_on_same_socket() {
    let mock_swg = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_swg_addr = mock_swg.local_addr().unwrap();

    let upstream = thread::spawn(move || {
        let (mut s, _) = mock_swg.accept().unwrap();
        // Cold attempt
        let _ = read_head(&mut s, 8192).unwrap();
        s.write_all(
            b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        // Leg 1 token -> reply with 407 continuation server token
        let h1 = read_head(&mut s, 8192).unwrap();
        assert!(String::from_utf8_lossy(&h1.head).contains("Proxy-Authorization: Negotiate "));
        s.write_all(
            b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Negotiate Zm9vYmFy\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        // Leg 2 token -> 200 OK
        let h2 = read_head(&mut s, 8192).unwrap();
        assert!(String::from_utf8_lossy(&h2.head).contains("Proxy-Authorization: Negotiate "));
        s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
        let _ = s.write_all(b"multi-leg-ok");
        let _ = s.shutdown(Shutdown::Write);
    });

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "proxy.corp.local".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::ValidSpnego {
                tokens: vec![
                    synthetic_spnego_kerberos_token(b"leg1"),
                    synthetic_spnego_kerberos_token(b"leg2"),
                ],
            },
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("proxy.corp.local", 8080, mock_swg_addr)]),
    );

    let mut cli = TcpStream::connect(proxy.addr).unwrap();
    cli.write_all(b"CONNECT ghcr.io:443 HTTP/1.1\r\nHost: ghcr.io:443\r\n\r\n")
        .unwrap();
    let head = read_head(&mut cli, 4096).unwrap();
    assert!(String::from_utf8_lossy(&head.head).starts_with("HTTP/1.1 200"));
    let _ = cli.shutdown(Shutdown::Write);
    let mut body = head.leftover;
    cli.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"multi-leg-ok");
    upstream.join().unwrap();
}

#[test]
fn ntlm_token_injection_is_hard_blocked_before_wire_transmission() {
    let mock_swg = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_swg_addr = mock_swg.local_addr().unwrap();
    let saw_auth_header = Arc::new(AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_auth_header);

    let upstream = thread::spawn(move || {
        let (mut s, _) = mock_swg.accept().unwrap();
        let _ = read_head(&mut s, 8192).unwrap();
        s.write_all(
            b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
        s.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        if String::from_utf8_lossy(&buf).contains("Proxy-Authorization:") {
            saw_flag.store(true, Ordering::SeqCst);
        }
    });

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "proxy.corp.local".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NtlmPoisoned,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("proxy.corp.local", 8080, mock_swg_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
    assert!(resp.contains("X-Proxy-Error: ntlm-blocked"));
    upstream.join().unwrap();
    assert!(!saw_auth_header.load(Ordering::SeqCst));
}

#[test]
fn upstream_407_without_negotiate_kdc_no_creds_and_403_never_fall_back_to_direct() {
    for (scenario, upstream_reply, auth_mode, expected_status) in [
        (
            "ntlm-only-407",
            b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: NTLM\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n".as_slice(),
            MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"unused")],
            },
            "HTTP/1.1 502 Bad Gateway",
        ),
        (
            "kdc-no-credentials",
            b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n".as_slice(),
            MockAuthMode::NoCredentials,
            "HTTP/1.1 502 Bad Gateway",
        ),
        (
            "swg-403-url-blocked",
            b"HTTP/1.1 403 URLBlocked\r\nContent-Length: 7\r\n\r\nblocked".as_slice(),
            MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"unused")],
            },
            "HTTP/1.1 403 URLBlocked",
        ),
    ] {
        let mock_swg = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_swg_addr = mock_swg.local_addr().unwrap();
        let direct_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let direct_addr = direct_listener.local_addr().unwrap();
        let reply = upstream_reply.to_vec();

        let t = thread::spawn(move || {
            let (mut s, _) = mock_swg.accept().unwrap();
            let _ = read_head(&mut s, 8192).unwrap();
            s.write_all(&reply).unwrap();
        });

        let proxy = start_test_proxy(
            ProxyConfig::default(),
            MockPac {
                result: Ok(vec![
                    ProxyHop::HttpProxy {
                        host: "swg.corp.local".to_owned(),
                        port: 8080,
                    },
                    ProxyHop::Direct,
                ]),
            },
            MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
            MockAuth {
                mode: auth_mode,
                calls: Arc::new(AtomicUsize::new(0)),
                spns: Arc::new(Mutex::new(Vec::new())),
            },
            MapDialer::new(&[
                ("swg.corp.local", 8080, mock_swg_addr),
                ("github.com", 443, direct_addr),
            ]),
        );

        let resp = send_raw_and_read_all(
            proxy.addr,
            b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n",
        );
        assert!(
            resp.starts_with(expected_status),
            "scenario {scenario}: expected {expected_status}, got {resp}"
        );
        t.join().unwrap();

        direct_listener.set_nonblocking(true).unwrap();
        assert!(
            direct_listener.accept().is_err(),
            "scenario {scenario} MUST NOT fall back to DIRECT"
        );
    }
}

#[test]
fn optional_allowed_proxies_pinning_enforces_pre_and_post_cname_and_cidr() {
    let mock_swg = TcpListener::bind("127.0.0.1:0").unwrap();
    mock_swg.set_nonblocking(true).unwrap();
    let mock_swg_addr = mock_swg.local_addr().unwrap();

    // Case 1: Raw proxy host allowed (.alize) BUT CNAME redirects to rogue.attacker.invalid ->
    // MUST block with 403 BEFORE dialing the proxy or invoking SSPI!
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let cfg = ProxyConfig {
        allowed_proxies: parse_proxy_pin_list(".alize, 161.48.0.0/16").unwrap(),
        ..ProxyConfig::default()
    };

    let proxy = start_test_proxy(
        cfg.clone(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "tricky.proxy.alize".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(
            &[("tricky.proxy.alize", "rogue.attacker.invalid")],
            Arc::new(AtomicUsize::new(0)),
        ),
        MockAuth {
            mode: MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"never")],
            },
            calls: Arc::clone(&auth_calls),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("tricky.proxy.alize", 8080, mock_swg_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(resp.contains("X-Proxy-Error: proxy-not-allowed"));
    assert!(
        mock_swg.accept().is_err(),
        "rogue post-CNAME proxy must not be dialed"
    );
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);

    // Case 2: Raw proxy host NOT in allowed_proxies (.evilalize suffix trick) -> blocked pre-connect.
    let proxy2 = start_test_proxy(
        cfg,
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "proxy.evilalize".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"never")],
            },
            calls: Arc::clone(&auth_calls),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[]),
    );
    let resp2 = send_raw_and_read_all(
        proxy2.addr,
        b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n",
    );
    assert!(resp2.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(auth_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn off_vpn_pac_unreachable_fail_closed_vs_opt_in_direct() {
    let proxy_closed = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Err(PacError::Unreachable {
                code: 12167,
                detail: "unable to download PAC".to_owned(),
            }),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[]),
    );
    let resp = send_raw_and_read_all(
        proxy_closed.addr,
        b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
    assert!(resp.contains("X-Proxy-Error: pac-unreachable"));

    // Opt-in Direct off-VPN mode routes DIRECT cleanly.
    let direct_origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = direct_origin.local_addr().unwrap();
    let t_origin = thread::spawn(move || {
        let (mut s, _) = direct_origin.accept().unwrap();
        let _ = s.write_all(b"direct-tls");
        let _ = s.shutdown(Shutdown::Write);
    });

    let cfg = ProxyConfig {
        off_vpn_policy: OffVpnPolicy::Direct,
        ..ProxyConfig::default()
    };
    let proxy_direct = start_test_proxy(
        cfg,
        MockPac {
            result: Err(PacError::Unreachable {
                code: 12167,
                detail: "off-vpn".to_owned(),
            }),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("github.com", 443, origin_addr)]),
    );

    let mut cli = TcpStream::connect(proxy_direct.addr).unwrap();
    cli.write_all(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n")
        .unwrap();
    let head = read_head(&mut cli, 4096).unwrap();
    assert!(String::from_utf8_lossy(&head.head).starts_with("HTTP/1.1 200"));
    let _ = cli.shutdown(Shutdown::Write);
    let mut body = head.leftover;
    cli.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"direct-tls");
    t_origin.join().unwrap();
}

#[test]
fn pac_transport_failover_dead_proxy_to_alive_proxy() {
    let alive = TcpListener::bind("127.0.0.1:0").unwrap();
    let alive_addr = alive.local_addr().unwrap();
    let t = thread::spawn(move || {
        let (mut s, _) = alive.accept().unwrap();
        let _ = read_head(&mut s, 8192).unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalive")
            .unwrap();
    });

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![
                ProxyHop::HttpProxy {
                    host: "dead-proxy.corp.local".to_owned(),
                    port: 8080,
                },
                ProxyHop::HttpProxy {
                    host: "alive-proxy.corp.local".to_owned(),
                    port: 8080,
                },
            ]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("alive-proxy.corp.local", 8080, alive_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"GET http://archive.ubuntu.com/ubuntu/InRelease HTTP/1.1\r\nHost: archive.ubuntu.com\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp.ends_with("alive"));
    t.join().unwrap();
}

#[test]
fn blocks_ssrf_loopback_non_allowed_ports_oversized_headers_and_smuggling() {
    let cfg = ProxyConfig {
        max_header_bytes: 512,
        ..ProxyConfig::default()
    };
    let proxy = start_test_proxy(
        cfg,
        MockPac {
            result: Ok(vec![ProxyHop::Direct]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[]),
    );

    // Loopback SSRF targets
    for target in [
        "127.0.0.1:443",
        "[::1]:443",
        "localhost:443",
        "[::ffff:127.0.0.1]:443",
    ] {
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        let resp = send_raw_and_read_all(proxy.addr, req.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "target {target} must be blocked: {resp}"
        );
    }

    // Disallowed CONNECT port (SSH 22)
    let resp_ssh = send_raw_and_read_all(
        proxy.addr,
        b"CONNECT github.com:22 HTTP/1.1\r\nHost: github.com:22\r\n\r\n",
    );
    assert!(resp_ssh.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert!(resp_ssh.contains("X-Proxy-Error: port-not-allowed"));

    // Oversized header (> 512 bytes) -> 431
    let big_hdr = format!(
        "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nX-Big: {}\r\n\r\n",
        "A".repeat(600)
    );
    let resp_431 = send_raw_and_read_all(proxy.addr, big_hdr.as_bytes());
    assert!(resp_431.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));

    // Request smuggling (CL + TE) -> 400
    let smuggle = b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    let resp_400 = send_raw_and_read_all(proxy.addr, smuggle);
    assert!(resp_400.starts_with("HTTP/1.1 400 Bad Request\r\n"));
}

#[test]
fn plain_http_streams_large_body_and_chunked_and_redacts_query_strings() {
    const LARGE_BYTES: usize = 12 * 1024 * 1024; // 12 MiB streaming test

    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();

    let t_origin = thread::spawn(move || {
        // Request 1: 12 MiB Content-Length download
        let (mut s1, _) = origin.accept().unwrap();
        let h1 = read_head(&mut s1, 8192).unwrap();
        assert!(
            String::from_utf8_lossy(&h1.head)
                .starts_with("GET /ubuntu/big.deb?token=super_secret_sas HTTP/1.1\r\n")
        );
        let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {LARGE_BYTES}\r\n\r\n");
        s1.write_all(hdr.as_bytes()).unwrap();
        let block = vec![b'X'; 65_536];
        let mut remaining = LARGE_BYTES;
        while remaining > 0 {
            let chunk = remaining.min(block.len());
            s1.write_all(&block[..chunk]).unwrap();
            remaining -= chunk;
        }

        // Request 2: Chunked response
        let (mut s2, _) = origin.accept().unwrap();
        let _ = read_head(&mut s2, 8192).unwrap();
        s2.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        .unwrap();
    });

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::Direct]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("archive.ubuntu.com", 80, origin_addr)]),
    );

    // Stream 12 MiB response and verify exact byte count.
    let mut c1 = TcpStream::connect(proxy.addr).unwrap();
    c1.write_all(
        b"GET http://archive.ubuntu.com/ubuntu/big.deb?token=super_secret_sas HTTP/1.1\r\nHost: archive.ubuntu.com\r\n\r\n",
    )
    .unwrap();
    let h1 = read_head(&mut c1, 4096).unwrap();
    assert!(String::from_utf8_lossy(&h1.head).starts_with("HTTP/1.1 200 OK\r\n"));
    let mut total_bytes = h1.leftover.len();
    let mut buf = [0u8; 65_536];
    loop {
        let n = c1.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        total_bytes += n;
    }
    assert_eq!(total_bytes, LARGE_BYTES);

    // Stream chunked response.
    let resp_chunked = send_raw_and_read_all(
        proxy.addr,
        b"GET http://archive.ubuntu.com/ubuntu/chunked HTTP/1.1\r\nHost: archive.ubuntu.com\r\n\r\n",
    );
    assert!(resp_chunked.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp_chunked.contains("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"));

    t_origin.join().unwrap();

    // Verify secret query string was redacted from all log lines!
    let all_logs = proxy.logs.lines().join("\n");
    assert!(all_logs.contains("http://archive.ubuntu.com/ubuntu/big.deb"));
    assert!(!all_logs.contains("super_secret_sas"));
}

#[test]
fn handles_early_407_during_large_streaming_upload_and_caches_preemptive_kerberos() {
    let mock_swg = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_swg_addr = mock_swg.local_addr().unwrap();

    let t_swg = thread::spawn(move || {
        // Upload 1 (cold, > 64 KiB): immediately reply 407 WITHOUT reading the upload body.
        let (mut s1, _) = mock_swg.accept().unwrap();
        let h1 = read_head(&mut s1, 8192).unwrap();
        let h1_str = String::from_utf8_lossy(&h1.head);
        assert!(!h1_str.contains("Proxy-Authorization:"));
        s1.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        drop(s1);

        // Upload 2 (warm): MUST carry preemptive Proxy-Authorization: Negotiate and stream full body.
        let (mut s2, _) = mock_swg.accept().unwrap();
        let h2 = read_head(&mut s2, 8192).unwrap();
        let h2_str = String::from_utf8_lossy(&h2.head);
        assert!(h2_str.contains("Proxy-Authorization: Negotiate "));
        let mut received = h2.leftover.len();
        let mut buf = [0u8; 8192];
        while received < 100_000 {
            let n = s2.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            received += n;
        }
        assert_eq!(received, 100_000);
        s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nuploaded")
            .unwrap();
    });

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "swg.corp.example".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"upload-tok")],
            },
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("swg.corp.example", 8080, mock_swg_addr)]),
    );

    // Cold upload larger than 64 KiB replay buffer: client sends head only (or partial body) while
    // proxy immediately sends 407; pacgate must capture 407 and cache requires_kerberos.
    let mut c1 = TcpStream::connect(proxy.addr).unwrap();
    c1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c1.write_all(
        b"POST http://upload.example/blob HTTP/1.1\r\nHost: upload.example\r\nContent-Length: 100000\r\n\r\n",
    )
    .unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).unwrap();
    let r1_str = String::from_utf8_lossy(&r1);
    assert!(
        r1_str.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "{r1_str}"
    );
    assert!(r1_str.contains("X-Proxy-Error: cold-streaming-407-retry"));

    // Second upload must now succeed with preemptive Kerberos in 1 RTT!
    let mut c2 = TcpStream::connect(proxy.addr).unwrap();
    c2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c2.write_all(
        b"POST http://upload.example/blob HTTP/1.1\r\nHost: upload.example\r\nContent-Length: 100000\r\n\r\n",
    )
    .unwrap();
    c2.write_all(&vec![b'Z'; 100_000]).unwrap();
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).unwrap();
    let r2_str = String::from_utf8_lossy(&r2);
    assert!(r2_str.starts_with("HTTP/1.1 200 OK\r\n"), "{r2_str}");
    assert!(r2_str.ends_with("uploaded"));

    t_swg.join().unwrap();
}

#[test]
fn handles_expect_100_continue_103_early_hints_and_regenerates_mismatched_host() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();

    let t_origin = thread::spawn(move || {
        // Req 1: Expect: 100-continue with small body -> sends 100 Continue, reads body, replies 200.
        let (mut s1, _) = origin.accept().unwrap();
        let h1 = read_head(&mut s1, 8192).unwrap();
        let h1_str = String::from_utf8_lossy(&h1.head);
        assert!(h1_str.contains("Host: real.example:8080\r\n"), "{h1_str}");
        assert!(!h1_str.contains("Host: wrong.example"), "{h1_str}");
        s1.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        s1.flush().unwrap();
        let mut body = h1.leftover;
        while body.len() < 11 {
            let mut b = [0u8; 64];
            let n = s1.read(&mut b).unwrap();
            if n == 0 {
                break;
            }
            body.extend_from_slice(&b[..n]);
        }
        assert_eq!(&body[..11], b"hello-world");
        s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();

        // Req 2: Sends 103 Early Hints + 200 OK coalesced in the same TCP write.
        let (mut s2, _) = origin.accept().unwrap();
        let _ = read_head(&mut s2, 8192).unwrap();
        s2.write_all(
            b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal",
        )
        .unwrap();
    });

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::Direct]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("real.example", 8080, origin_addr)]),
    );

    // Client 1: Expect: 100-continue + mismatched Host header.
    let mut c1 = TcpStream::connect(proxy.addr).unwrap();
    c1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c1.write_all(
        b"POST http://real.example:8080/upload HTTP/1.1\r\nHost: wrong.example\r\nExpect: 100-continue\r\nContent-Length: 11\r\n\r\n",
    )
    .unwrap();
    let interim = read_head(&mut c1, 4096).unwrap();
    assert!(String::from_utf8_lossy(&interim.head).starts_with("HTTP/1.1 100 Continue\r\n"));
    c1.write_all(b"hello-world").unwrap();
    let mut final1 = interim.leftover;
    c1.read_to_end(&mut final1).unwrap();
    let final1_str = String::from_utf8_lossy(&final1);
    assert!(
        final1_str.starts_with("HTTP/1.1 200 OK\r\n"),
        "{final1_str}"
    );
    assert!(final1_str.ends_with("ok"));

    // Client 2: receives both 103 Early Hints and final 200 OK.
    let resp2 = send_raw_and_read_all(
        proxy.addr,
        b"GET http://real.example:8080/page HTTP/1.1\r\nHost: real.example:8080\r\n\r\n",
    );
    assert!(resp2.contains("HTTP/1.1 103 Early Hints\r\n"), "{resp2}");
    assert!(resp2.contains("HTTP/1.1 200 OK\r\n"), "{resp2}");
    assert!(resp2.ends_with("final"), "{resp2}");

    t_origin.join().unwrap();
}

#[test]
fn aborts_oversized_chunked_407_drain_incrementally_and_reconnects_for_kerberos() {
    let mock_swg = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_swg_addr = mock_swg.local_addr().unwrap();

    let t_swg = thread::spawn(move || {
        // Conn 1: 407 with chunked body declaring a 300 KiB chunk (> 256 KiB drain cap).
        let (mut s1, _) = mock_swg.accept().unwrap();
        let _ = read_head(&mut s1, 8192).unwrap();
        // Send header + chunk size line exceeding 256 KiB (0x4b000 = 307200) without sending payload;
        // pacgate must abort draining immediately on the chunk header and open Conn 2!
        let _ = s1.write_all(
            b"HTTP/1.1 407 Proxy Auth Required\r\nProxy-Authenticate: Negotiate\r\nTransfer-Encoding: chunked\r\n\r\n4b000\r\n",
        );

        // Conn 2: fresh connection with Kerberos Negotiate token -> 200 OK.
        let (mut s2, _) = mock_swg.accept().unwrap();
        let h2 = read_head(&mut s2, 8192).unwrap();
        assert!(String::from_utf8_lossy(&h2.head).contains("Proxy-Authorization: Negotiate "));
        s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
            .unwrap();
    });

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "swg-chunked.corp.example".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::ValidSpnego {
                tokens: vec![synthetic_spnego_kerberos_token(b"chunk-407-tok")],
            },
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("swg-chunked.corp.example", 8080, mock_swg_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.ends_with("done"));
    t_swg.join().unwrap();
}

#[test]
fn active_streaming_upload_survives_past_handshake_timeout_and_preserves_framing() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();

    const UPLOAD_LEN: usize = 70_000; // > 64 KiB so it uses concurrent streaming path
    let t_origin = thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        let h = read_head(&mut s, 8192).unwrap();
        let h_str = String::from_utf8_lossy(&h.head);
        // Connection: Content-Length must NOT have stripped Content-Length!
        assert!(
            h_str.contains(&format!("Content-Length: {UPLOAD_LEN}\r\n")),
            "Content-Length missing: {h_str}"
        );
        let mut received = h.leftover.len();
        let mut buf = [0u8; 8192];
        while received < UPLOAD_LEN {
            let n = s.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            received += n;
        }
        assert_eq!(received, UPLOAD_LEN);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nstreamed")
            .unwrap();
    });

    let cfg = ProxyConfig {
        handshake_timeout: Duration::from_millis(200),
        ..ProxyConfig::default()
    };
    let proxy = start_test_proxy(
        cfg,
        MockPac {
            result: Ok(vec![ProxyHop::Direct]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("slow-upload.example", 80, origin_addr)]),
    );

    let mut cli = TcpStream::connect(proxy.addr).unwrap();
    cli.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let head = format!(
        "POST http://slow-upload.example/put HTTP/1.1\r\nHost: slow-upload.example\r\nConnection: Content-Length\r\nContent-Length: {UPLOAD_LEN}\r\n\r\n"
    );
    cli.write_all(head.as_bytes()).unwrap();
    // Trickle 7 chunks of 10,000 bytes spaced 60ms apart (~420ms total > 200ms handshake_timeout).
    let chunk = vec![b'U'; 10_000];
    for _ in 0..7 {
        cli.write_all(&chunk).unwrap();
        cli.flush().unwrap();
        thread::sleep(Duration::from_millis(60));
    }

    let mut resp = Vec::new();
    cli.read_to_end(&mut resp).unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"), "{resp_str}");
    assert!(resp_str.ends_with("streamed"), "{resp_str}");
    t_origin.join().unwrap();
}

#[test]
fn uses_refreshed_pac_hops_when_stale_proxy_fails() {
    struct SwitchingPac {
        refresh_calls: Arc<AtomicUsize>,
    }

    impl PacResolver for SwitchingPac {
        fn resolve(&self, _url: &str, force_refresh: bool) -> Result<PacResolution, PacError> {
            if force_refresh {
                self.refresh_calls.fetch_add(1, Ordering::SeqCst);
                Ok(PacResolution {
                    hops: vec![ProxyHop::HttpProxy {
                        host: "fresh-swg.corp.example".to_owned(),
                        port: 8080,
                    }],
                    source: PacSource::PacScript,
                })
            } else {
                Ok(PacResolution {
                    hops: vec![ProxyHop::HttpProxy {
                        host: "stale-swg.corp.example".to_owned(),
                        port: 8080,
                    }],
                    source: PacSource::PacScript,
                })
            }
        }

        fn describe_config(&self) -> Result<IeProxySnapshot, PacError> {
            Ok(IeProxySnapshot {
                auto_detect: false,
                auto_config_url: Some("http://proxy.example/pac".to_owned()),
                static_proxy: None,
                static_bypass: None,
            })
        }
    }

    let fresh_swg = TcpListener::bind("127.0.0.1:0").unwrap();
    let fresh_addr = fresh_swg.local_addr().unwrap();

    let t_swg = thread::spawn(move || {
        let (mut s, _) = fresh_swg.accept().unwrap();
        let h = read_head(&mut s, 8192).unwrap();
        assert!(
            String::from_utf8_lossy(&h.head)
                .starts_with("GET http://example.com/fresh HTTP/1.1\r\n")
        );
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nrefreshed")
            .unwrap();
    });

    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let proxy = start_test_proxy(
        ProxyConfig::default(),
        SwitchingPac {
            refresh_calls: Arc::clone(&refresh_calls),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        // Only fresh-swg.corp.example is reachable; stale-swg.corp.example refuses connection.
        MapDialer::new(&[("fresh-swg.corp.example", 8080, fresh_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"GET http://example.com/fresh HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.ends_with("refreshed"), "{resp}");
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
    t_swg.join().unwrap();
}

#[test]
fn enforces_post_cname_pinning_for_unauthenticated_proxies() {
    let evil_proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let evil_addr = evil_proxy.local_addr().unwrap();
    let dns_calls = Arc::new(AtomicUsize::new(0));

    let cfg = ProxyConfig {
        allowed_proxies: parse_proxy_pin_list(".corp.example").unwrap(),
        ..ProxyConfig::default()
    };
    let proxy = start_test_proxy(
        cfg,
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "alias.corp.example".to_owned(),
                port: 8080,
            }]),
        },
        // Alias matches .corp.example, but forward CNAME points outside the allowlist!
        MockDns::new(
            &[("alias.corp.example", "rogue.outside.invalid")],
            Arc::clone(&dns_calls),
        ),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("alias.corp.example", 8080, evil_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
    assert!(resp.contains("X-Proxy-Error: proxy-not-allowed"));
    assert!(dns_calls.load(Ordering::SeqCst) >= 1);
}

#[test]
fn rejects_unsupported_proxy_scheme_during_pac_refresh_without_falling_back_to_stale_direct() {
    struct SocksOnRefreshPac;
    impl PacResolver for SocksOnRefreshPac {
        fn resolve(&self, _url: &str, force_refresh: bool) -> Result<PacResolution, PacError> {
            if force_refresh {
                Err(PacError::UnsupportedProxyScheme("SOCKS".to_owned()))
            } else {
                Ok(PacResolution {
                    hops: vec![
                        ProxyHop::HttpProxy {
                            host: "dead-proxy.corp.example".to_owned(),
                            port: 8080,
                        },
                        ProxyHop::Direct,
                    ],
                    source: PacSource::PacScript,
                })
            }
        }
        fn describe_config(&self) -> Result<IeProxySnapshot, PacError> {
            Ok(IeProxySnapshot {
                auto_detect: false,
                auto_config_url: Some("http://proxy.example/pac".to_owned()),
                static_proxy: None,
                static_bypass: None,
            })
        }
    }

    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        SocksOnRefreshPac,
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        // Origin is reachable via DIRECT, so falling back to stale DIRECT would have returned 200.
        MapDialer::new(&[("example.com", 80, origin_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{resp}");
    assert!(resp.contains("X-Proxy-Error: unsupported-proxy-scheme"));
}

#[test]
fn dechunks_chunked_response_for_http10_client() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();

    let t_origin = thread::spawn(move || {
        let (mut s, _) = origin.accept().unwrap();
        let _ = read_head(&mut s, 8192).unwrap();
        s.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: ignore\r\n\r\n",
        )
        .unwrap();
    });

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::Direct]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("legacy.example", 80, origin_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"GET http://legacy.example/data HTTP/1.0\r\nHost: legacy.example\r\n\r\n",
    );
    assert!(resp.starts_with("HTTP/1.0 200 OK\r\n"), "{resp}");
    assert!(!resp.to_ascii_lowercase().contains("transfer-encoding:"));
    assert!(resp.ends_with("\r\n\r\nhello world"), "{resp}");
    t_origin.join().unwrap();
}

#[test]
fn reframes_close_delimited_response_as_chunked_and_omits_terminator_on_upstream_timeout() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = origin.local_addr().unwrap();

    let t_origin = thread::spawn(move || {
        // Req 1: clean close-delimited EOF -> HTTP/1.1 client gets valid chunked terminator `0\r\n\r\n`.
        let (mut s1, _) = origin.accept().unwrap();
        let _ = read_head(&mut s1, 8192).unwrap();
        s1.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ncomplete")
            .unwrap();
        drop(s1);

        // Req 2: close-delimited body stalls past handshake_timeout -> no `0\r\n\r\n` terminator!
        let (mut s2, _) = origin.accept().unwrap();
        let _ = read_head(&mut s2, 8192).unwrap();
        s2.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npart1")
            .unwrap();
        s2.flush().unwrap();
        thread::sleep(Duration::from_millis(350));
        drop(s2);
    });

    let cfg = ProxyConfig {
        handshake_timeout: Duration::from_millis(120),
        ..ProxyConfig::default()
    };
    let proxy = start_test_proxy(
        cfg,
        MockPac {
            result: Ok(vec![ProxyHop::Direct]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("eof.example", 80, origin_addr)]),
    );

    let r1 = send_raw_and_read_all(
        proxy.addr,
        b"GET http://eof.example/ok HTTP/1.1\r\nHost: eof.example\r\n\r\n",
    );
    assert!(r1.starts_with("HTTP/1.1 200 OK\r\n"), "{r1}");
    assert!(r1.contains("Transfer-Encoding: chunked\r\n"), "{r1}");
    assert!(r1.ends_with("8\r\ncomplete\r\n0\r\n\r\n"), "{r1}");

    let r2 = send_raw_and_read_all(
        proxy.addr,
        b"GET http://eof.example/stall HTTP/1.1\r\nHost: eof.example\r\n\r\n",
    );
    assert!(r2.starts_with("HTTP/1.1 200 OK\r\n"), "{r2}");
    assert!(r2.contains("Transfer-Encoding: chunked\r\n"), "{r2}");
    assert!(r2.contains("5\r\npart1\r\n"), "{r2}");
    assert!(
        !r2.ends_with("0\r\n\r\n"),
        "truncated close-delimited body must NOT emit terminating chunk: {r2}"
    );

    t_origin.join().unwrap();
}

#[test]
fn forwards_connect_user_agent_without_leaking_sensitive_headers() {
    let mock_swg = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_swg_addr = mock_swg.local_addr().unwrap();

    let t_swg = thread::spawn(move || {
        let (mut s, _) = mock_swg.accept().unwrap();
        let h = read_head(&mut s, 8192).unwrap();
        let head = String::from_utf8_lossy(&h.head);
        assert!(
            head.starts_with("CONNECT ghcr.io:443 HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains("User-Agent: curl/8.14.1\r\n"), "{head}");
        assert!(!head.contains("Cookie:"), "{head}");
        assert!(!head.contains("Authorization:"), "{head}");
        s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
    });

    let proxy = start_test_proxy(
        ProxyConfig::default(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "swg.corp.example".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("swg.corp.example", 8080, mock_swg_addr)]),
    );

    let resp = send_raw_and_read_all(
        proxy.addr,
        b"CONNECT ghcr.io:443 HTTP/1.1\r\nHost: ghcr.io:443\r\nUser-Agent: curl/8.14.1\r\nCookie: secret=1\r\nAuthorization: Bearer tok\r\n\r\n",
    );
    assert!(
        resp.starts_with("HTTP/1.1 200 Connection Established\r\n"),
        "{resp}"
    );
    t_swg.join().unwrap();
}

#[test]
fn uses_curl_user_agent_on_connect_and_proxied_http_when_enabled() {
    use pacgate_core::policy::{DEFAULT_CURL_USER_AGENT, UserAgentMode};

    let expected_ua_header = format!("User-Agent: {DEFAULT_CURL_USER_AGENT}\r\n");

    // 1. CONNECT request with a different client User-Agent and sensitive headers.
    let mock_swg_connect = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_swg_connect_addr = mock_swg_connect.local_addr().unwrap();
    let expected_ua_connect = expected_ua_header.clone();

    let t_connect = thread::spawn(move || {
        {
            // First connection: custom client UA replaced with curl UA.
            let (mut s, _) = mock_swg_connect.accept().unwrap();
            let h = read_head(&mut s, 8192).unwrap();
            let head = String::from_utf8_lossy(&h.head);
            assert!(
                head.starts_with("CONNECT ghcr.io:443 HTTP/1.1\r\n"),
                "{head}"
            );
            assert!(head.contains(&expected_ua_connect), "{head}");
            assert!(!head.contains("CustomTool/1.0"), "{head}");
            assert!(!head.contains("Cookie:"), "{head}");
            assert!(!head.contains("Authorization:"), "{head}");
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
        }

        {
            // Second connection: missing client UA still emits curl UA.
            let (mut s2, _) = mock_swg_connect.accept().unwrap();
            let h2 = read_head(&mut s2, 8192).unwrap();
            let head2 = String::from_utf8_lossy(&h2.head);
            assert!(head2.contains(&expected_ua_connect), "{head2}");
            s2.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
        }
    });

    let cfg = ProxyConfig {
        user_agent_mode: UserAgentMode::Curl,
        ..ProxyConfig::default()
    };
    let proxy = start_test_proxy(
        cfg.clone(),
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "swg.corp.example".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("swg.corp.example", 8080, mock_swg_connect_addr)]),
    );

    let resp1 = send_raw_and_read_all(
        proxy.addr,
        b"CONNECT ghcr.io:443 HTTP/1.1\r\nHost: ghcr.io:443\r\nUser-Agent: CustomTool/1.0\r\nCookie: secret=1\r\nAuthorization: Bearer tok\r\n\r\n",
    );
    assert!(
        resp1.starts_with("HTTP/1.1 200 Connection Established\r\n"),
        "{resp1}"
    );
    let resp2 = send_raw_and_read_all(
        proxy.addr,
        b"CONNECT ghcr.io:443 HTTP/1.1\r\nHost: ghcr.io:443\r\n\r\n",
    );
    assert!(
        resp2.starts_with("HTTP/1.1 200 Connection Established\r\n"),
        "{resp2}"
    );
    t_connect.join().unwrap();

    // 2. Proxied plain HTTP request also replaces User-Agent with curl UA.
    let mock_swg_http = TcpListener::bind("127.0.0.1:0").unwrap();
    let mock_swg_http_addr = mock_swg_http.local_addr().unwrap();
    let expected_ua_http = expected_ua_header;

    let t_http = thread::spawn(move || {
        let (mut s, _) = mock_swg_http.accept().unwrap();
        let h = read_head(&mut s, 8192).unwrap();
        let head = String::from_utf8_lossy(&h.head);
        assert!(
            head.starts_with("GET http://archive.ubuntu.com/ubuntu/ HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(head.contains(&expected_ua_http), "{head}");
        assert!(!head.contains("Debian APT-HTTP"), "{head}");
        assert_eq!(
            head.to_ascii_lowercase().matches("user-agent:").count(),
            1,
            "{head}"
        );
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });

    let proxy_http = start_test_proxy(
        cfg,
        MockPac {
            result: Ok(vec![ProxyHop::HttpProxy {
                host: "swg.corp.example".to_owned(),
                port: 8080,
            }]),
        },
        MockDns::new(&[], Arc::new(AtomicUsize::new(0))),
        MockAuth {
            mode: MockAuthMode::NoCredentials,
            calls: Arc::new(AtomicUsize::new(0)),
            spns: Arc::new(Mutex::new(Vec::new())),
        },
        MapDialer::new(&[("swg.corp.example", 8080, mock_swg_http_addr)]),
    );

    let resp_http = send_raw_and_read_all(
        proxy_http.addr,
        b"GET http://archive.ubuntu.com/ubuntu/ HTTP/1.1\r\nHost: archive.ubuntu.com\r\nUser-Agent: Debian APT-HTTP/2.8\r\nConnection: close\r\n\r\n",
    );
    assert!(resp_http.starts_with("HTTP/1.1 200 OK\r\n"), "{resp_http}");
    t_http.join().unwrap();
}
