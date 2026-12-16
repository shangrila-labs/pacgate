// SPDX-License-Identifier: Apache-2.0

//! Live Windows OS DLL smoke tests executed on `windows-latest` CI.
//!
//! Exercises real `winhttp.dll`, `dnsapi.dll`, `secur32.dll`, `advapi32.dll`, `kernel32.dll`,
//! and `user32.dll` bindings to validate ABI struct layouts, RAII cleanup, `!ntlm` SSPI
//! credential acquisition, and per-user environment probing on genuine Windows runners.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use pacgate_core::setup::{EnvEntry, EnvValueKind, UserEnvStore};
use pacgate_core::traits::{AuthPackage, CnameResolver, KerberosAuth, PacResolver, PolicyStore};
use pacgate_win32::{
    WinDnsCnameResolver, WinHklmPolicyStore, WinHttpPacResolver, WinSspiKerberosAuth,
    WinUserEnvStore, install_ctrl_handler,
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

#[test]
fn user_env_store_probes_ipv6_reads_hkcu_roundtrips_and_broadcasts() {
    let store = WinUserEnvStore::new();
    let _ipv6_disabled = store
        .is_host_ipv6_disabled()
        .expect("read-only DisabledComponents probe should succeed");
    let _path_entry = store
        .get_var("Path")
        .expect("read-only HKCU\\Environment\\Path query should succeed");
    let missing = store
        .get_var("__PACGATE_SMOKE_ABSENT_VAR__")
        .expect("missing HKCU\\Environment variable should return Ok(None)");
    assert!(missing.is_none());

    // Round-trip both REG_SZ and REG_EXPAND_SZ on an isolated ephemeral test key with RAII cleanup.
    let tmp_var = format!("__PACGATE_SMOKE_VAR_{}__", std::process::id());
    struct Cleanup<'a>(&'a WinUserEnvStore, String);
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            let _ = self.0.delete_var(&self.1);
        }
    }
    let _guard = Cleanup(&store, tmp_var.clone());

    let sz = EnvEntry {
        value: "http://127.0.0.1:3128".to_owned(),
        kind: EnvValueKind::Sz,
    };
    store.set_var(&tmp_var, &sz).expect("set REG_SZ");
    assert_eq!(store.get_var(&tmp_var).expect("get REG_SZ"), Some(sz));

    let expand = EnvEntry {
        value: r"%LOCALAPPDATA%\Programs\pacgate".to_owned(),
        kind: EnvValueKind::ExpandSz,
    };
    store.set_var(&tmp_var, &expand).expect("set REG_EXPAND_SZ");
    assert_eq!(
        store.get_var(&tmp_var).expect("get REG_EXPAND_SZ"),
        Some(expand)
    );

    store.delete_var(&tmp_var).expect("delete ephemeral var");
    assert_eq!(store.get_var(&tmp_var).expect("confirm deleted"), None);

    store
        .broadcast_change()
        .expect("SendMessageTimeoutW(WM_SETTINGCHANGE) should succeed cleanly");
}
