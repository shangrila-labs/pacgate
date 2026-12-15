// SPDX-License-Identifier: Apache-2.0

//! Live Windows OS DLL smoke tests executed on `windows-latest` CI.
//!
//! Exercises real `winhttp.dll`, `dnsapi.dll`, `secur32.dll`, `advapi32.dll`, and
//! `kernel32.dll` bindings to validate ABI struct layouts, RAII cleanup, and `!ntlm`
//! SSPI credential acquisition on genuine Windows runners.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use pacgate_core::traits::{AuthPackage, CnameResolver, KerberosAuth, PacResolver, PolicyStore};
use pacgate_win32::{
    WinDnsCnameResolver, WinHklmPolicyStore, WinHttpPacResolver, WinSspiKerberosAuth,
    install_ctrl_handler,
};

#[test]
fn winhttp_reads_ie_proxy_config_and_resolves_url() {
    let resolver = WinHttpPacResolver::new(false);
    let snapshot = resolver
        .describe_config()
        .expect("WinHttpGetIEProxyConfigForCurrentUser should succeed on Windows");
    // On default GitHub Actions Windows runner (no PAC/static proxy), resolve returns Direct.
    let res = resolver
        .resolve("https://github.com:443/", false)
        .expect("WinHttpPacResolver::resolve should succeed");
    assert!(!res.hops.is_empty());
    // Force refresh exercises session tear-down & re-creation cleanly.
    let res2 = resolver
        .resolve("https://github.com:443/", true)
        .expect("forced refresh should succeed");
    assert!(!res2.hops.is_empty());
    let _ = snapshot;
}

#[test]
fn dnsapi_cname_query_for_localhost_returns_none_cleanly() {
    let dns = WinDnsCnameResolver::new();
    let cname = dns
        .resolve_cname_step("localhost")
        .expect("DnsQuery_W(CNAME) on localhost should not fail");
    assert_eq!(cname, None);
}

#[test]
fn sspi_acquires_outbound_credentials_for_negotiate_no_ntlm_and_raw_kerberos() {
    let auth = WinSspiKerberosAuth::new();

    // Validate Negotiate SSP accepts SEC_WINNT_AUTH_IDENTITY_EXW with PackageList = "!ntlm"
    // on real Windows secur32.dll.
    let _neg_session = auth
        .begin_session("HTTP/localhost", AuthPackage::NegotiateKerberosOnly)
        .expect("AcquireCredentialsHandleW(Negotiate, PackageList=!ntlm) must return SEC_E_OK");

    // Validate raw Kerberos SSP credential handle acquisition as well (used by --diagnose).
    let _krb_session = auth
        .begin_session("HTTP/localhost", AuthPackage::RawKerberos)
        .expect("AcquireCredentialsHandleW(Kerberos) must return SEC_E_OK");
}

#[test]
fn hklm_policy_store_returns_none_when_key_absent() {
    let store = WinHklmPolicyStore::new();
    let policy = store
        .load_hklm_policy()
        .expect("missing HKLM\\SOFTWARE\\Policies\\pacgate should return Ok(None)");
    assert!(policy.is_none());
}

#[test]
fn console_ctrl_handler_registers_cleanly() {
    let flag = Arc::new(AtomicBool::new(false));
    install_ctrl_handler(flag).expect("SetConsoleCtrlHandler should succeed");
}
