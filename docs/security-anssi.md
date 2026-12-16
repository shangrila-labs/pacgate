# ANSSI Security Conformance & Traceability Matrix

This document maps `pacgate`'s security invariants, Rust coding rules, and operational controls directly to ANSSI guidance and the exact source modules enforcing them.

---

## 1. ANSSI-PA-074 v1.0 — Secure Rust Application Development

Reference: [*Règles de programmation pour le développement d'applications sécurisées en Rust* (ANSSI-PA-074 v1.0)](https://messervices.cyber.gouv.fr/guides/regles-de-programmation-pour-le-developpement-dapplications-securisees-en-rust).

| Rule / Principle | Requirement | Enforcement in `pacgate` |
| --- | --- | --- |
| **`#![forbid(unsafe_code)]` core** | Confine `unsafe` to the minimal audited FFI perimeter. | `#![forbid(unsafe_code)]` enforced at crate root in `crates/pacgate-core/src/lib.rs` and `src/main.rs`. Only `crates/pacgate-secret` (volatile zeroize) and `crates/pacgate-win32` (Win32 FFI) contain `unsafe`, with `unsafe_op_in_unsafe_fn = "deny"` workspace-wide and `// SAFETY:` proofs on every block. |
| **R7 & R8** | Keep dependencies minimal, current, and vulnerability-audited. | **Strictly zero external Cargo crates** verified on every PR by `.github/scripts/check_zero_deps.py`, plus OSV-Scanner (`.github/workflows/osv-scanner.yml`), CycloneDX SBOM (`.github/scripts/generate_sbom.py`), and Dependabot 7-day cooldowns (`.github/dependabot.yml`). |
| **R10 / Overflow & Panic Safety** | Eliminate unexpected panics and silent integer overflows in release builds. | `Cargo.toml` sets `[profile.release] overflow-checks = true`, `panic = "abort"`, and workspace Clippy denies `unwrap_used`, `expect_used`, `indexing_slicing`, `panic`, and `mem_forget` in all production code (`clippy.toml` exempts only tests). |
| **R12** | Typed error enums implementing `Error + Display + Debug + Send + Sync + 'static`. | Verified by compile-time trait bound test in `crates/pacgate-core/src/error.rs` across `PacgateError`, `PolicyError`, `ParseError`, `PacError`, `DnsError`, and `AuthError`. |
| **R16 & R49** | Never unwind across FFI boundaries; isolate worker threads. | `crates/pacgate-win32/src/ctrl.rs` wraps `SetConsoleCtrlHandler` callback in `std::panic::catch_unwind`. `crates/pacgate-core/src/server.rs` wraps every worker connection in `std::panic::catch_unwind`. |
| **R27** | Explicitly zeroize sensitive material in memory promptly. | `crates/pacgate-secret/src/lib.rs` provides volatile `zeroize_slice`, `SecretBytes`, and `SecretString` (redacting `Debug`). `crates/pacgate-core/src/router.rs` explicitly calls `.zeroize()` on serialized request headers, raw SSPI tokens, and Base64 `Proxy-Authorization` values immediately after writing to the socket; `crates/pacgate-win32/src/sspi.rs` explicitly zeroizes SSPI output `SecBuffer` memory **before** `FreeContextBuffer` and zeroizes input challenge copies immediately after `InitializeSecurityContextW`. |
| **R40** | Validate all pointers returned by FFI for non-null before dereferencing. | `crates/pacgate-win32/src/ffi.rs` (`from_wide_ptr`), `winhttp.rs`, `dns.rs`, `sspi.rs`, and `registry.rs` check `.is_null()` before every dereference and bound UTF-16 scans (`MAX_WIN32_WIDE_LEN = 32_768`) and DNS linked-list walks (`64`). |
| **R44** | Use dedicated opaque handle types instead of raw `*mut c_void`. | `crates/pacgate-win32/src/ffi.rs` defines `OpaqueHInternet` / `HInternet` and `OpaqueHKey` / `HKey`, with compile-time `x86_64-pc-windows-msvc` `size_of`/`offset_of!` ABI layout assertions. |
| **R46** | Never pass `Drop` types by value across FFI; guarantee deterministic cleanup. | All FFI structs (`SecHandle`, `TimeStamp`, `WinHttp*`, `DnsRecordW`) are plain `#[repr(C)]` without `Drop`; RAII wrappers (`WinHttpSession`, `IeProxyConfigGuard`, `ProxyInfoGuard`, `DnsRecordListGuard`, `CredHandleGuard`, `CtxHandleGuard`, `SspiOutBufferGuard`, `RegKeyGuard`) release every handle/buffer deterministically in infallible `Drop`. |

---

## 2. ANSSI-PA-066 — Proxy Mediation, PAC & Kerberos Hardening

| Rule | Requirement | Enforcement in `pacgate` |
| --- | --- | --- |
| **R22, R29** | Explicit proxy mediation; no silent bypass to `DIRECT`. | `crates/pacgate-core/src/router.rs` NEVER falls back to `DIRECT` when a PAC-selected upstream proxy returns `407`, `403`, or fails Kerberos auth (`upstream_407_without_negotiate_kdc_no_creds_and_403_never_fall_back_to_direct` integration test). Only TCP transport failures trigger failover across ordered PAC hops. `SOCKS` schemes are rejected rather than downgraded (`pac_parse.rs`). |
| **R30** | Non-modifiability of corporate proxy policy by standard users. | `crates/pacgate-win32/src/registry.rs` reads `HKLM\SOFTWARE\Policies\pacgate` (`KEY_READ \| KEY_WOW64_64KEY`). `crates/pacgate-core/src/policy.rs` (`resolve_policy`) fails fast with `PolicyError::LockedByPolicy` (exit code `2`) if any CLI flag attempts to override an HKLM-locked setting. |
| **R31** | Mitigate plain-HTTP PAC spoofing and credential downgrade. | 1. WPAD (`fAutoDetect`) is disabled by default (`wpad_enabled = false`).<br>2. `fAutoLogonIfChallenged` is permanently `0` (`FALSE`) on `WinHttpGetProxyForUrl`.<br>3. `WinSspiKerberosAuth` uses `Negotiate` with `SEC_WINNT_AUTH_IDENTITY_EXW { PackageList: "!ntlm" }` and omits `ISC_REQ_DELEGATE`. Because Kerberos requires an Active Directory KDC ticket, unregistered rogue proxies fail with `SEC_E_NO_CREDENTIALS`.<br>4. Safe-core `assert_not_ntlm_token` (`crates/pacgate-core/src/auth_guard.rs`) blocks raw `NTLMSSP\0` and NTLMSSP ASN.1 OID (`1.3.6.1.4.1.311.2.2.10`) before wire transmission.<br>5. Literal-IP PAC proxies skip DNS/SSPI and fail closed (`502`) on `407`.<br>6. Optional `AllowedProxies` pinning (`crates/pacgate-core/src/proxy_pin.rs`) supports DNS-label suffixes and IPv4/IPv6 CIDRs checked **both before and after** forward-only CNAME canonicalization (never reverse PTR). |

---

## 3. ANSSI-PG-040 & ANSSI-PA-054 — Workstation Hardening & Off-VPN Control

| Rule | Requirement | Enforcement in `pacgate` |
| --- | --- | --- |
| **ANSSI-PG-040 R1, R7, R22** | Minimize network exposure; bind strictly to loopback. | `ProxyConfig::validate()` and `ProxyServer::bind()` / `from_listener()` (`crates/pacgate-core/src/policy.rs`, `server.rs`) reject any non-loopback address (`127.0.0.1` enforced). `is_forbidden_target_host` blocks loopback/unspecified SSRF targets (`127.0.0.0/8`, `::1`, `localhost`, `::ffff:127.x.x.x`, `0.0.0.0`, `::`). `CONNECT` ports default to `[443, 80, 8080, 8443]`. |
| **ANSSI-PG-040 R25** | Zero degradation of existing OS security posture. | `pacgate` is read-only toward OS state: never touches IPv6 `DisabledComponents`, WinINet/WinHTTP settings, Windows Defender/SEP rules, or WSL global config. |
| **ANSSI-PA-054 R19, R20-** | Fail closed when corporate security gateway / PAC is unreachable off-VPN. | `OffVpnPolicy::FailClosed` is the compiled-in default, returning `503 Service Unavailable` (`X-Proxy-Error: pac-unreachable`) whenever WinHTTP cannot fetch the PAC script (`12167`/`12002`/`12180`). Opt-in `Direct` requires explicit admin policy or unlocked CLI flag. |

---

## 4. Protocol, Resource Bounds & Logging Hygiene

- **HTTP Request Smuggling Prevention (`crates/pacgate-core/src/http.rs`):** Rejects conflicting `Content-Length` + `Transfer-Encoding`, mismatched duplicate `Content-Length`, non-`chunked` `Transfer-Encoding`, obs-fold header continuations, and CR/LF/NUL injection. Plain HTTP enforces `Connection: close` per transaction and strips all RFC 9110 hop-by-hop headers (including client `Proxy-Authorization`).
- **Local DoS Bounds:** Concurrent clients capped at `256` via RAII `ConnSlotGuard` (`503` on saturation); HTTP header blocks capped at `64 KiB` (`431` on client / `502` on upstream); cold-replay plain-HTTP body buffer capped at `64 KiB`; `407` drain capped at `256 KiB`; monotonic shared-activity idle tunnel timeout (`600s` default); bounded CNAME (`60s` TTL, max `8` hops, loop detection) and auth-requirement caches (`256` entries).
- **Secret-Free UTC Logging (`ANSSI LOG R3/R4`, `crates/pacgate-core/src/log.rs`, `src/logfile.rs`):** Single-line UTC RFC 3339 timestamps, control-character escaping, automatic URL query-string / fragment / userinfo redaction (`redact_url_for_log`), and zero logging of `Proxy-Authorization`, `Authorization`, `Cookie`, `Set-Cookie`, or SSPI tokens. Rotating local file sink caps disk use (`5 MiB` × `3` backups).
- **Static CRT & Minimal Binary Attack Surface (`.cargo/config.toml`, `.github/scripts/check_windows_imports.py`):** Compiled with `+crt-static`; CI validates the PE32+ Import Table imports strictly zero dynamic CRT DLLs and only allowlisted Windows OS DLLs (`kernel32.dll`, `ws2_32.dll`, `winhttp.dll`, `dnsapi.dll`, `secur32.dll`, `advapi32.dll`, `ntdll.dll`, `api-ms-win-core-*`).
