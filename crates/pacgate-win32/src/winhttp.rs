// SPDX-License-Identifier: Apache-2.0

//! Live Windows WinHTTP PAC resolver (`winhttp.dll`) with RAII cleanup and seamless
//! Ethernet/VPN session refresh.

#[cfg(not(windows))]
use pacgate_core::error::PacError;
#[cfg(not(windows))]
use pacgate_core::traits::{IeProxySnapshot, PacResolution, PacResolver};

/// Extracts `(scheme, host)` from an absolute `http://` or `https://` URL string.
#[cfg(any(windows, test))]
pub(crate) fn extract_scheme_and_host(url: &str) -> (&str, &str) {
    let Some((scheme, rest)) = url.split_once("://") else {
        return ("http", "");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(after_bracket) = host_port.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else if let Some((h, _)) = host_port.rsplit_once(':') {
        h
    } else {
        host_port
    };
    (scheme, host)
}

#[cfg(windows)]
mod platform {
    use std::ptr;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use pacgate_core::error::PacError;
    use pacgate_core::pac_parse::{host_matches_ie_bypass, parse_winhttp_proxy_list};
    use pacgate_core::traits::{IeProxySnapshot, PacResolution, PacResolver, PacSource, ProxyHop};

    use super::extract_scheme_and_host;
    use crate::ffi::win::{
        ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR, ERROR_WINHTTP_AUTODETECTION_FAILED,
        ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT, ERROR_WINHTTP_LOGIN_FAILURE, ERROR_WINHTTP_TIMEOUT,
        ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT, GetLastError, GlobalFree, HInternet,
        WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_AUTO_DETECT_TYPE_DHCP, WINHTTP_AUTO_DETECT_TYPE_DNS_A,
        WINHTTP_AUTOPROXY_AUTO_DETECT, WINHTTP_AUTOPROXY_CONFIG_URL,
        WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY, WinHttpAutoProxyOptions, WinHttpCloseHandle,
        WinHttpCurrentUserIeProxyConfig, WinHttpGetIEProxyConfigForCurrentUser,
        WinHttpGetProxyForUrl, WinHttpOpen, WinHttpProxyInfo,
    };
    use crate::ffi::{MAX_WIN32_WIDE_LEN, from_wide_ptr, to_wide_nul};

    const IE_CONFIG_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
    const FORCE_REFRESH_DEBOUNCE: Duration = Duration::from_secs(2);

    /// RAII wrapper around a WinHTTP session handle (`WinHttpCloseHandle` on drop).
    struct WinHttpSession {
        handle: HInternet,
    }

    // SAFETY: Microsoft WinHTTP session HINTERNET handles are thread-safe and further
    // serialized by the enclosing `Mutex<WinHttpState>`.
    unsafe impl Send for WinHttpSession {}

    impl WinHttpSession {
        fn open() -> Result<Self, PacError> {
            let agent =
                to_wide_nul(concat!("pacgate/", env!("CARGO_PKG_VERSION"))).map_err(|detail| {
                    PacError::PlatformFailure {
                        code: 0,
                        detail: detail.to_owned(),
                    }
                })?;
            // SAFETY: `agent` is a valid NUL-terminated UTF-16 string; all other pointers are null
            // per `WINHTTP_ACCESS_TYPE_NO_PROXY` documentation.
            let handle = unsafe {
                WinHttpOpen(
                    agent.as_ptr(),
                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                    ptr::null(),
                    ptr::null(),
                    0,
                )
            };
            if handle.is_null() {
                // SAFETY: Calling `GetLastError` immediately after a failed Win32 call is safe.
                let code = unsafe { GetLastError() };
                return Err(PacError::PlatformFailure {
                    code,
                    detail: "WinHttpOpen failed".to_owned(),
                });
            }
            Ok(Self { handle })
        }
    }

    impl Drop for WinHttpSession {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` was returned by `WinHttpOpen` and is closed once in Drop.
                let _ = unsafe { WinHttpCloseHandle(self.handle) };
                self.handle = ptr::null_mut();
            }
        }
    }

    /// RAII guard freeing `WINHTTP_CURRENT_USER_IE_PROXY_CONFIG` strings via `GlobalFree`.
    struct IeProxyConfigGuard {
        raw: WinHttpCurrentUserIeProxyConfig,
    }

    impl IeProxyConfigGuard {
        fn read_current_user() -> Result<Self, PacError> {
            let mut raw = WinHttpCurrentUserIeProxyConfig {
                f_auto_detect: 0,
                lpsz_auto_config_url: ptr::null_mut(),
                lpsz_proxy: ptr::null_mut(),
                lpsz_proxy_bypass: ptr::null_mut(),
            };
            // SAFETY: `raw` is properly initialized and outlives the synchronous WinHTTP call.
            let ok = unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut raw) };
            if ok == 0 {
                // SAFETY: Calling `GetLastError` immediately after WinHTTP failure is safe.
                let code = unsafe { GetLastError() };
                return Err(PacError::PlatformFailure {
                    code,
                    detail: "WinHttpGetIEProxyConfigForCurrentUser failed".to_owned(),
                });
            }
            Ok(Self { raw })
        }

        fn to_snapshot(&self) -> IeProxySnapshot {
            // SAFETY: Pointers come directly from `WinHttpGetIEProxyConfigForCurrentUser`,
            // are checked for non-null by `from_wide_ptr`, and remain valid until `self` drops.
            let auto_config_url =
                unsafe { from_wide_ptr(self.raw.lpsz_auto_config_url, MAX_WIN32_WIDE_LEN) };
            // SAFETY: Same lifetime guarantee from `WinHttpGetIEProxyConfigForCurrentUser`.
            let static_proxy = unsafe { from_wide_ptr(self.raw.lpsz_proxy, MAX_WIN32_WIDE_LEN) };
            // SAFETY: Same lifetime guarantee from `WinHttpGetIEProxyConfigForCurrentUser`.
            let static_bypass =
                unsafe { from_wide_ptr(self.raw.lpsz_proxy_bypass, MAX_WIN32_WIDE_LEN) };
            IeProxySnapshot {
                auto_detect: self.raw.f_auto_detect != 0,
                auto_config_url,
                static_proxy,
                static_bypass,
            }
        }
    }

    impl Drop for IeProxyConfigGuard {
        fn drop(&mut self) {
            if !self.raw.lpsz_auto_config_url.is_null() {
                // SAFETY: WinHTTP allocates these LPWSTR fields with GlobalAlloc; freed once.
                let _ = unsafe { GlobalFree(self.raw.lpsz_auto_config_url) };
                self.raw.lpsz_auto_config_url = ptr::null_mut();
            }
            if !self.raw.lpsz_proxy.is_null() {
                // SAFETY: Allocated by WinHTTP; freed once.
                let _ = unsafe { GlobalFree(self.raw.lpsz_proxy) };
                self.raw.lpsz_proxy = ptr::null_mut();
            }
            if !self.raw.lpsz_proxy_bypass.is_null() {
                // SAFETY: Allocated by WinHTTP; freed once.
                let _ = unsafe { GlobalFree(self.raw.lpsz_proxy_bypass) };
                self.raw.lpsz_proxy_bypass = ptr::null_mut();
            }
        }
    }

    /// RAII guard freeing `WINHTTP_PROXY_INFO` strings via `GlobalFree`.
    struct ProxyInfoGuard {
        raw: WinHttpProxyInfo,
    }

    impl ProxyInfoGuard {
        fn empty() -> Self {
            Self {
                raw: WinHttpProxyInfo {
                    dw_access_type: 0,
                    lpsz_proxy: ptr::null_mut(),
                    lpsz_proxy_bypass: ptr::null_mut(),
                },
            }
        }

        fn proxy_string(&self) -> Option<String> {
            // SAFETY: Pointer comes from `WinHttpGetProxyForUrl` and is checked for non-null.
            unsafe { from_wide_ptr(self.raw.lpsz_proxy, MAX_WIN32_WIDE_LEN) }
        }
    }

    impl Drop for ProxyInfoGuard {
        fn drop(&mut self) {
            if !self.raw.lpsz_proxy.is_null() {
                // SAFETY: Allocated by WinHTTP; freed once.
                let _ = unsafe { GlobalFree(self.raw.lpsz_proxy) };
                self.raw.lpsz_proxy = ptr::null_mut();
            }
            if !self.raw.lpsz_proxy_bypass.is_null() {
                // SAFETY: Allocated by WinHTTP; freed once.
                let _ = unsafe { GlobalFree(self.raw.lpsz_proxy_bypass) };
                self.raw.lpsz_proxy_bypass = ptr::null_mut();
            }
        }
    }

    struct WinHttpState {
        session: Option<WinHttpSession>,
        cached_ie: Option<IeProxySnapshot>,
        last_ie_refresh: Option<Instant>,
        last_force_refresh: Option<Instant>,
    }

    /// Live Windows `winhttp.dll` PAC resolver implementing [`PacResolver`].
    pub struct WinHttpPacResolver {
        wpad_enabled: bool,
        state: Mutex<WinHttpState>,
    }

    impl WinHttpPacResolver {
        /// Creates a new `WinHttpPacResolver`. WPAD is disabled by default (`wpad_enabled = false`).
        #[must_use]
        pub fn new(wpad_enabled: bool) -> Self {
            Self {
                wpad_enabled,
                state: Mutex::new(WinHttpState {
                    session: None,
                    cached_ie: None,
                    last_ie_refresh: None,
                    last_force_refresh: None,
                }),
            }
        }

        fn evaluate_autoproxy(
            session: &WinHttpSession,
            target_url: &str,
            scheme: &str,
            pac_url: Option<&str>,
        ) -> Result<PacResolution, PacError> {
            let url_wide = to_wide_nul(target_url).map_err(|detail| PacError::PlatformFailure {
                code: 0,
                detail: detail.to_owned(),
            })?;
            let pac_wide = match pac_url {
                Some(u) => Some(to_wide_nul(u).map_err(|detail| PacError::PlatformFailure {
                    code: 0,
                    detail: detail.to_owned(),
                })?),
                None => None,
            };

            let (base_flags, auto_detect_flags, pac_ptr) = match &pac_wide {
                Some(w) => (WINHTTP_AUTOPROXY_CONFIG_URL, 0, w.as_ptr()),
                None => (
                    WINHTTP_AUTOPROXY_AUTO_DETECT,
                    WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A,
                    ptr::null(),
                ),
            };

            // First try out-of-process WinHttpAutoProxySvc (matches Edge / Windows default);
            // fall back once to in-process execution only on service error (12178).
            let mut flags_attempt = base_flags | WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY;
            for attempt in 0..2 {
                let options = WinHttpAutoProxyOptions {
                    dw_flags: flags_attempt,
                    dw_auto_detect_flags: auto_detect_flags,
                    lpsz_auto_config_url: pac_ptr,
                    lpv_reserved: ptr::null_mut(),
                    dw_reserved: 0,
                    // Security invariant: NEVER silently authenticate when fetching PAC scripts.
                    f_auto_logon_if_challenged: 0,
                };
                let mut info = ProxyInfoGuard::empty();
                // SAFETY: `session.handle` is an open WinHTTP session, `url_wide` and `pac_wide`
                // are NUL-terminated UTF-16 slices outliving the call, and `info.raw` is valid.
                let ok = unsafe {
                    WinHttpGetProxyForUrl(
                        session.handle,
                        url_wide.as_ptr(),
                        &options,
                        &mut info.raw,
                    )
                };
                if ok != 0 {
                    if info.raw.dw_access_type == WINHTTP_ACCESS_TYPE_NO_PROXY {
                        return Ok(PacResolution {
                            hops: vec![ProxyHop::Direct],
                            source: PacSource::PacScript,
                        });
                    }
                    if info.raw.dw_access_type == WINHTTP_ACCESS_TYPE_NAMED_PROXY {
                        let proxy_str = info.proxy_string().unwrap_or_default();
                        let hops = parse_winhttp_proxy_list(&proxy_str, scheme)?;
                        return Ok(PacResolution {
                            hops,
                            source: PacSource::PacScript,
                        });
                    }
                    return Ok(PacResolution {
                        hops: vec![ProxyHop::Direct],
                        source: PacSource::PacScript,
                    });
                }

                // SAFETY: Immediately reading Win32 last error after WinHttpGetProxyForUrl failure.
                let code = unsafe { GetLastError() };
                if attempt == 0 && code == ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR {
                    flags_attempt = base_flags;
                    continue;
                }
                return Err(classify_winhttp_error(code));
            }

            Err(PacError::PlatformFailure {
                code: 0,
                detail: "WinHttpGetProxyForUrl exhausted attempts".to_owned(),
            })
        }
    }

    fn classify_winhttp_error(code: u32) -> PacError {
        match code {
            ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT
            | ERROR_WINHTTP_TIMEOUT
            | ERROR_WINHTTP_AUTODETECTION_FAILED
            | ERROR_WINHTTP_LOGIN_FAILURE => PacError::Unreachable {
                code,
                detail: "WinHTTP unable to download or detect PAC script".to_owned(),
            },
            ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT => PacError::ScriptError {
                code,
                detail: "WinHTTP rejected malformed PAC script".to_owned(),
            },
            _ => PacError::PlatformFailure {
                code,
                detail: "WinHttpGetProxyForUrl failed".to_owned(),
            },
        }
    }

    impl PacResolver for WinHttpPacResolver {
        fn resolve(
            &self,
            target_url: &str,
            force_refresh: bool,
        ) -> Result<PacResolution, PacError> {
            let mut state = match self.state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let now = Instant::now();

            let do_force = force_refresh
                && state
                    .last_force_refresh
                    .is_none_or(|t| now.saturating_duration_since(t) >= FORCE_REFRESH_DEBOUNCE);
            if do_force {
                state.session = None;
                state.cached_ie = None;
                state.last_ie_refresh = None;
                state.last_force_refresh = Some(now);
            }

            let ie_stale = state
                .last_ie_refresh
                .is_none_or(|t| now.saturating_duration_since(t) >= IE_CONFIG_REFRESH_INTERVAL);
            if state.cached_ie.is_none() || ie_stale {
                let guard = IeProxyConfigGuard::read_current_user()?;
                state.cached_ie = Some(guard.to_snapshot());
                state.last_ie_refresh = Some(now);
            }

            let ie = state.cached_ie.clone().unwrap_or(IeProxySnapshot {
                auto_detect: false,
                auto_config_url: None,
                static_proxy: None,
                static_bypass: None,
            });
            let (scheme, host) = extract_scheme_and_host(target_url);

            if let Some(pac_url) = ie.auto_config_url.as_deref() {
                if state.session.is_none() {
                    state.session = Some(WinHttpSession::open()?);
                }
                let res = match state.session.as_ref() {
                    Some(sess) => Self::evaluate_autoproxy(sess, target_url, scheme, Some(pac_url)),
                    None => Err(PacError::PlatformFailure {
                        code: 0,
                        detail: "WinHTTP session unavailable".to_owned(),
                    }),
                };
                if matches!(res, Err(PacError::Unreachable { .. })) {
                    // Force fresh IE config check on next request so VPN reconnect heals immediately.
                    state.last_ie_refresh = None;
                }
                return res;
            }

            if self.wpad_enabled && ie.auto_detect {
                if state.session.is_none() {
                    state.session = Some(WinHttpSession::open()?);
                }
                let res = match state.session.as_ref() {
                    Some(sess) => Self::evaluate_autoproxy(sess, target_url, scheme, None),
                    None => Err(PacError::PlatformFailure {
                        code: 0,
                        detail: "WinHTTP session unavailable".to_owned(),
                    }),
                };
                if matches!(res, Err(PacError::Unreachable { .. })) {
                    state.last_ie_refresh = None;
                }
                return res;
            }

            if let Some(static_proxy) = ie.static_proxy.as_deref() {
                if let Some(bypass) = ie.static_bypass.as_deref()
                    && host_matches_ie_bypass(host, bypass)
                {
                    return Ok(PacResolution {
                        hops: vec![ProxyHop::Direct],
                        source: PacSource::StaticBypassDirect,
                    });
                }
                let hops = parse_winhttp_proxy_list(static_proxy, scheme)?;
                return Ok(PacResolution {
                    hops,
                    source: PacSource::StaticProxy,
                });
            }

            Ok(PacResolution {
                hops: vec![ProxyHop::Direct],
                source: PacSource::NoProxyConfigured,
            })
        }

        fn describe_config(&self) -> Result<IeProxySnapshot, PacError> {
            let guard = IeProxyConfigGuard::read_current_user()?;
            Ok(guard.to_snapshot())
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    /// Non-Windows stub returning clear platform errors when WinHTTP is invoked off-Windows.
    #[derive(Debug, Default)]
    pub struct WinHttpPacResolver {
        _wpad_enabled: bool,
    }

    impl WinHttpPacResolver {
        #[must_use]
        pub fn new(wpad_enabled: bool) -> Self {
            Self {
                _wpad_enabled: wpad_enabled,
            }
        }
    }

    impl PacResolver for WinHttpPacResolver {
        fn resolve(
            &self,
            _target_url: &str,
            _force_refresh: bool,
        ) -> Result<PacResolution, PacError> {
            Err(PacError::PlatformFailure {
                code: 0,
                detail: "WinHTTP PAC resolution is only available on Windows".to_owned(),
            })
        }

        fn describe_config(&self) -> Result<IeProxySnapshot, PacError> {
            Err(PacError::PlatformFailure {
                code: 0,
                detail: "WinHTTP IE proxy configuration is only available on Windows".to_owned(),
            })
        }
    }
}

pub use platform::WinHttpPacResolver;

#[cfg(test)]
mod tests {
    use super::extract_scheme_and_host;

    #[test]
    fn extracts_scheme_and_host_from_ipv4_ipv6_and_dns_urls() {
        assert_eq!(
            extract_scheme_and_host("https://github.com:443/"),
            ("https", "github.com")
        );
        assert_eq!(
            extract_scheme_and_host("http://archive.ubuntu.com/ubuntu/InRelease?k=v"),
            ("http", "archive.ubuntu.com")
        );
        assert_eq!(
            extract_scheme_and_host("https://[2001:db8::1]:8443/path"),
            ("https", "2001:db8::1")
        );
    }
}
