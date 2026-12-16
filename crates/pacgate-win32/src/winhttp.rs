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

/// Normalized WinHTTP `WINHTTP_PROXY_RESULT_ENTRY` record translated into [`ProxyHop`]s.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedWinHttpEntry {
    pub is_proxy: bool,
    pub proxy_scheme: i32,
    pub host: Option<String>,
    pub port: u16,
}

#[cfg(any(windows, test))]
const SCHEME_HTTP: i32 = 1;
#[cfg(any(windows, test))]
const SCHEME_HTTPS: i32 = 2;
#[cfg(any(windows, test))]
const SCHEME_FTP: i32 = 3;
#[cfg(any(windows, test))]
const SCHEME_SOCKS: i32 = 4;

/// Translates ordered `WINHTTP_PROXY_RESULT_ENTRY` items returned by `WinHttpGetProxyResult`
/// into ordered [`pacgate_core::traits::ProxyHop`] values, preserving mixed `PROXY ...; DIRECT`
/// failover entries and rejecting unsupported proxy schemes (e.g., SOCKS).
#[cfg(any(windows, test))]
pub(crate) fn translate_proxy_result_entries(
    entries: &[ParsedWinHttpEntry],
) -> Result<Vec<pacgate_core::traits::ProxyHop>, pacgate_core::error::PacError> {
    use pacgate_core::error::PacError;
    use pacgate_core::traits::ProxyHop;

    if entries.is_empty() {
        return Ok(vec![ProxyHop::Direct]);
    }

    let mut hops = Vec::with_capacity(entries.len());
    for entry in entries {
        if !entry.is_proxy {
            if !matches!(hops.last(), Some(ProxyHop::Direct)) {
                hops.push(ProxyHop::Direct);
            }
            continue;
        }
        let default_port = match entry.proxy_scheme {
            SCHEME_HTTP => 80,
            SCHEME_HTTPS => return Err(PacError::UnsupportedProxyScheme("HTTPS".to_owned())),
            SCHEME_SOCKS => return Err(PacError::UnsupportedProxyScheme("SOCKS".to_owned())),
            SCHEME_FTP => return Err(PacError::UnsupportedProxyScheme("FTP".to_owned())),
            other => {
                return Err(PacError::UnsupportedProxyScheme(format!("scheme({other})")));
            }
        };
        let host = entry
            .host
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| PacError::InvalidProxyEntry("empty WinHTTP proxy host".to_owned()))?;
        let port = if entry.port == 0 {
            default_port
        } else {
            entry.port
        };
        hops.push(ProxyHop::HttpProxy {
            host: host.to_owned(),
            port,
        });
    }

    if hops.is_empty() {
        hops.push(ProxyHop::Direct);
    }
    Ok(hops)
}

#[cfg(windows)]
mod platform {
    use std::ptr;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use pacgate_core::error::PacError;
    use pacgate_core::pac_parse::{host_matches_ie_bypass, parse_winhttp_proxy_list};
    use pacgate_core::traits::{IeProxySnapshot, PacResolution, PacResolver, PacSource, ProxyHop};

    use super::{ParsedWinHttpEntry, extract_scheme_and_host, translate_proxy_result_entries};
    use crate::ffi::win::{
        ERROR_IO_PENDING, ERROR_SUCCESS, ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR,
        ERROR_WINHTTP_AUTODETECTION_FAILED, ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT,
        ERROR_WINHTTP_LOGIN_FAILURE, ERROR_WINHTTP_TIMEOUT,
        ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT, GetLastError, GlobalFree, HInternet,
        WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_AUTO_DETECT_TYPE_DHCP, WINHTTP_AUTO_DETECT_TYPE_DNS_A,
        WINHTTP_AUTOPROXY_AUTO_DETECT, WINHTTP_AUTOPROXY_CONFIG_URL,
        WINHTTP_AUTOPROXY_RUN_INPROCESS, WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY,
        WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE, WINHTTP_CALLBACK_STATUS_REQUEST_ERROR,
        WINHTTP_FLAG_ASYNC, WINHTTP_RESET_ALL, WINHTTP_RESET_OUT_OF_PROC, WinHttpAsyncResult,
        WinHttpAutoProxyOptions, WinHttpCloseHandle, WinHttpCreateProxyResolver,
        WinHttpCurrentUserIeProxyConfig, WinHttpFreeProxyResult,
        WinHttpGetIEProxyConfigForCurrentUser, WinHttpGetProxyForUrl, WinHttpGetProxyForUrlEx,
        WinHttpGetProxyResult, WinHttpOpen, WinHttpProxyInfo, WinHttpProxyResult,
        WinHttpResetAutoProxy, WinHttpSetStatusCallback,
    };
    use crate::ffi::{MAX_WIN32_WIDE_LEN, from_wide_ptr, to_wide_nul};

    const IE_CONFIG_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
    const FORCE_REFRESH_DEBOUNCE: Duration = Duration::from_secs(2);
    const ASYNC_PAC_TIMEOUT: Duration = Duration::from_secs(15);

    /// Synchronization primitive shared via `Arc::into_raw` between the caller and the
    /// WinHTTP async status callback for a single `WinHttpGetProxyForUrlEx` call.
    struct AsyncCompletion {
        result: Mutex<Option<Result<(), u32>>>,
        cv: Condvar,
    }

    impl AsyncCompletion {
        fn new() -> Self {
            Self {
                result: Mutex::new(None),
                cv: Condvar::new(),
            }
        }

        fn complete(&self, outcome: Result<(), u32>) {
            let mut guard = match self.result.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = Some(outcome);
            self.cv.notify_one();
        }

        fn wait_timeout(&self, timeout: Duration) -> Result<(), u32> {
            let deadline = Instant::now() + timeout;
            let mut guard = match self.result.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            loop {
                if let Some(res) = *guard {
                    return res;
                }
                let now = Instant::now();
                if now >= deadline {
                    return Err(ERROR_WINHTTP_TIMEOUT);
                }
                let remaining = deadline.saturating_duration_since(now);
                let (next_guard, wait_res) = match self.cv.wait_timeout(guard, remaining) {
                    Ok(pair) => pair,
                    Err(poisoned) => poisoned.into_inner(),
                };
                guard = next_guard;
                if let Some(res) = *guard {
                    return res;
                }
                if wait_res.timed_out() {
                    return Err(ERROR_WINHTTP_TIMEOUT);
                }
            }
        }
    }

    /// WinHTTP async status callback for `WinHttpGetProxyForUrlEx`.
    ///
    /// # Safety
    /// Invoked by WinHTTP when `WinHttpGetProxyForUrlEx` returns `ERROR_IO_PENDING`.
    /// `dw_context` holds a cloned `Arc<AsyncCompletion>` pointer created via `Arc::into_raw`
    /// and reclaimed exactly once upon terminal completion (`GETPROXYFORURL_COMPLETE` or
    /// `REQUEST_ERROR`).
    unsafe extern "system" fn winhttp_proxy_callback(
        _h_internet: HInternet,
        dw_context: usize,
        dw_internet_status: u32,
        lpv_status_information: *const u8,
        dw_status_information_length: u32,
    ) {
        if dw_context == 0 {
            return;
        }
        match dw_internet_status {
            WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE => {
                // SAFETY: `dw_context` was created by `Arc::into_raw` for this pending call
                // and WinHTTP invokes this terminal callback at most once per call.
                let state = unsafe { Arc::from_raw(dw_context as *const AsyncCompletion) };
                state.complete(Ok(()));
            }
            WINHTTP_CALLBACK_STATUS_REQUEST_ERROR => {
                let err = if !lpv_status_information.is_null()
                    && (dw_status_information_length as usize)
                        >= std::mem::size_of::<WinHttpAsyncResult>()
                {
                    // SAFETY: WinHTTP passes a valid `WINHTTP_ASYNC_RESULT` pointer for
                    // `WINHTTP_CALLBACK_STATUS_REQUEST_ERROR`.
                    unsafe { (*(lpv_status_information.cast::<WinHttpAsyncResult>())).dw_error }
                } else {
                    ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR
                };
                // SAFETY: Same one-shot ownership transfer as above.
                let state = unsafe { Arc::from_raw(dw_context as *const AsyncCompletion) };
                state.complete(Err(err));
            }
            _ => {}
        }
    }

    /// RAII wrapper around an async WinHTTP session handle (`WinHttpCloseHandle` on drop).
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
            // SAFETY: `agent` is a valid NUL-terminated UTF-16 string; `WINHTTP_FLAG_ASYNC`
            // is required by `WinHttpGetProxyForUrlEx`.
            let handle = unsafe {
                WinHttpOpen(
                    agent.as_ptr(),
                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                    ptr::null(),
                    ptr::null(),
                    WINHTTP_FLAG_ASYNC,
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
            let sess = Self { handle };
            let flags = WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE
                | WINHTTP_CALLBACK_STATUS_REQUEST_ERROR;
            // SAFETY: `sess.handle` is a valid open WinHTTP session handle and
            // `winhttp_proxy_callback` has static lifetime and `extern "system"` ABI.
            let prev = unsafe {
                WinHttpSetStatusCallback(sess.handle, Some(winhttp_proxy_callback), flags, 0)
            };
            if prev == usize::MAX as *const u8 {
                // SAFETY: Immediately reading Win32 last error after callback registration failure.
                let code = unsafe { GetLastError() };
                return Err(PacError::PlatformFailure {
                    code,
                    detail: "WinHttpSetStatusCallback failed".to_owned(),
                });
            }
            Ok(sess)
        }

        /// Opens a short-lived synchronous WinHTTP session for the in-process
        /// `WinHttpGetProxyForUrl` recovery path when `WinHttpAutoProxySvc` is unavailable.
        fn open_sync() -> Result<Self, PacError> {
            let agent =
                to_wide_nul(concat!("pacgate/", env!("CARGO_PKG_VERSION"))).map_err(|detail| {
                    PacError::PlatformFailure {
                        code: 0,
                        detail: detail.to_owned(),
                    }
                })?;
            // SAFETY: `agent` is a valid NUL-terminated UTF-16 string; synchronous session (flags = 0).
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
                    detail: "WinHttpOpen (sync) failed".to_owned(),
                });
            }
            Ok(Self { handle })
        }

        /// Invalidates both in-process and out-of-process (`WinHttpAutoProxySvc`) PAC caches.
        fn reset_autoproxy(&self) {
            // SAFETY: `self.handle` is a valid open WinHTTP session handle.
            let _ = unsafe {
                WinHttpResetAutoProxy(self.handle, WINHTTP_RESET_ALL | WINHTTP_RESET_OUT_OF_PROC)
            };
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

    /// RAII wrapper around a WinHTTP proxy resolver handle (`WinHttpCreateProxyResolver`).
    struct WinHttpProxyResolver {
        handle: HInternet,
    }

    impl WinHttpProxyResolver {
        fn create(session: &WinHttpSession) -> Result<Self, PacError> {
            let mut handle: HInternet = ptr::null_mut();
            // SAFETY: `session.handle` is a valid async WinHTTP session handle and `handle`
            // is a valid out-pointer.
            let err = unsafe { WinHttpCreateProxyResolver(session.handle, &mut handle) };
            if err != ERROR_SUCCESS || handle.is_null() {
                return Err(PacError::PlatformFailure {
                    code: err,
                    detail: "WinHttpCreateProxyResolver failed".to_owned(),
                });
            }
            Ok(Self { handle })
        }
    }

    impl Drop for WinHttpProxyResolver {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` was returned by `WinHttpCreateProxyResolver`; freed once.
                let _ = unsafe { WinHttpCloseHandle(self.handle) };
                self.handle = ptr::null_mut();
            }
        }
    }

    /// RAII guard freeing `WINHTTP_PROXY_RESULT` via `WinHttpFreeProxyResult`.
    struct ProxyResultGuard {
        raw: WinHttpProxyResult,
    }

    impl ProxyResultGuard {
        fn fetch(resolver: &WinHttpProxyResolver) -> Result<Self, PacError> {
            let mut raw = WinHttpProxyResult {
                c_entries: 0,
                p_entries: ptr::null_mut(),
            };
            // SAFETY: `resolver.handle` has completed `WinHttpGetProxyForUrlEx` successfully
            // and `raw` is a valid out-pointer.
            let err = unsafe { WinHttpGetProxyResult(resolver.handle, &mut raw) };
            if err != ERROR_SUCCESS {
                return Err(classify_winhttp_error(err));
            }
            Ok(Self { raw })
        }

        fn to_hops(&self) -> Result<Vec<ProxyHop>, PacError> {
            if self.raw.c_entries == 0 || self.raw.p_entries.is_null() {
                return Ok(vec![ProxyHop::Direct]);
            }
            let count = (self.raw.c_entries as usize).min(64);
            // SAFETY: `self.raw.p_entries` is non-null and valid for `self.raw.c_entries`
            // elements until `WinHttpFreeProxyResult` runs in Drop.
            let raw_entries = unsafe { std::slice::from_raw_parts(self.raw.p_entries, count) };
            let mut parsed = Vec::with_capacity(raw_entries.len());
            for e in raw_entries {
                // SAFETY: `e.pwsz_proxy` is checked for non-null by `from_wide_ptr` and valid
                // until `self` drops.
                let host = unsafe { from_wide_ptr(e.pwsz_proxy, MAX_WIN32_WIDE_LEN) };
                parsed.push(ParsedWinHttpEntry {
                    is_proxy: e.f_proxy != 0,
                    proxy_scheme: e.proxy_scheme,
                    host,
                    port: e.proxy_port,
                });
            }
            translate_proxy_result_entries(&parsed)
        }
    }

    impl Drop for ProxyResultGuard {
        fn drop(&mut self) {
            if !self.raw.p_entries.is_null() {
                // SAFETY: `self.raw` was populated by `WinHttpGetProxyResult` and freed once.
                unsafe { WinHttpFreeProxyResult(&mut self.raw) };
                self.raw.p_entries = ptr::null_mut();
                self.raw.c_entries = 0;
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

    struct WinHttpState {
        session: Option<WinHttpSession>,
        cached_ie: Option<IeProxySnapshot>,
        last_ie_refresh: Option<Instant>,
        last_force_refresh: Option<Instant>,
        pending_service_reset: bool,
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
                    pending_service_reset: false,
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

            // Primary path: out-of-process WinHttpAutoProxySvc via WinHttpGetProxyForUrlEx
            // (matches Edge and preserves full ordered `PROXY ...; DIRECT` failover entries).
            let resolver = WinHttpProxyResolver::create(session)?;
            let options = WinHttpAutoProxyOptions {
                dw_flags: base_flags | WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY,
                dw_auto_detect_flags: auto_detect_flags,
                lpsz_auto_config_url: pac_ptr,
                lpv_reserved: ptr::null_mut(),
                dw_reserved: 0,
                // Security invariant: NEVER silently authenticate when fetching PAC scripts.
                f_auto_logon_if_challenged: 0,
            };

            let completion = Arc::new(AsyncCompletion::new());
            let ctx_ptr = Arc::into_raw(Arc::clone(&completion)) as usize;
            // SAFETY: `resolver.handle` is a valid async WinHTTP proxy resolver handle,
            // `url_wide` and `pac_wide` outlive the call, and `ctx_ptr` holds a cloned Arc
            // reclaimed either by the callback (on `ERROR_IO_PENDING`) or immediately below.
            let err = unsafe {
                WinHttpGetProxyForUrlEx(resolver.handle, url_wide.as_ptr(), &options, ctx_ptr)
            };

            let outcome = if err == ERROR_IO_PENDING {
                completion.wait_timeout(ASYNC_PAC_TIMEOUT)
            } else {
                // Callback will not run; reclaim the extra Arc reference immediately.
                // SAFETY: `ctx_ptr` was produced by `Arc::into_raw` above and not consumed.
                let _ = unsafe { Arc::from_raw(ctx_ptr as *const AsyncCompletion) };
                if err == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(err)
                }
            };

            match outcome {
                Ok(()) => {
                    let result = ProxyResultGuard::fetch(&resolver)?;
                    let hops = result.to_hops()?;
                    Ok(PacResolution {
                        hops,
                        source: PacSource::PacScript,
                    })
                }
                // `WinHttpGetProxyForUrlEx` always executes out-of-process; if WinHttpAutoProxySvc
                // is unavailable (12178), fall back to synchronous `WinHttpGetProxyForUrl` with
                // `WINHTTP_AUTOPROXY_RUN_INPROCESS`.
                Err(ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR) => Self::evaluate_autoproxy_inproc(
                    &url_wide,
                    base_flags,
                    auto_detect_flags,
                    pac_ptr,
                    scheme,
                ),
                Err(code) => Err(classify_winhttp_error(code)),
            }
        }

        fn evaluate_autoproxy_inproc(
            url_wide: &[u16],
            base_flags: u32,
            auto_detect_flags: u32,
            pac_ptr: *const u16,
            scheme: &str,
        ) -> Result<PacResolution, PacError> {
            /// RAII guard freeing `WINHTTP_PROXY_INFO` strings via `GlobalFree`.
            struct ProxyInfoGuard {
                raw: WinHttpProxyInfo,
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

            let sync_session = WinHttpSession::open_sync()?;
            let options = WinHttpAutoProxyOptions {
                dw_flags: base_flags | WINHTTP_AUTOPROXY_RUN_INPROCESS,
                dw_auto_detect_flags: auto_detect_flags,
                lpsz_auto_config_url: pac_ptr,
                lpv_reserved: ptr::null_mut(),
                dw_reserved: 0,
                f_auto_logon_if_challenged: 0,
            };
            let mut info = ProxyInfoGuard {
                raw: WinHttpProxyInfo {
                    dw_access_type: 0,
                    lpsz_proxy: ptr::null_mut(),
                    lpsz_proxy_bypass: ptr::null_mut(),
                },
            };
            // SAFETY: `sync_session.handle` is a valid synchronous WinHTTP session handle,
            // `url_wide` and `pac_ptr` are valid NUL-terminated UTF-16 pointers outliving the call.
            let ok = unsafe {
                WinHttpGetProxyForUrl(
                    sync_session.handle,
                    url_wide.as_ptr(),
                    &options,
                    &mut info.raw,
                )
            };
            if ok == 0 {
                // SAFETY: Immediately reading Win32 last error after WinHttpGetProxyForUrl failure.
                let code = unsafe { GetLastError() };
                return Err(classify_winhttp_error(code));
            }
            if info.raw.dw_access_type == WINHTTP_ACCESS_TYPE_NAMED_PROXY {
                // SAFETY: Pointer comes from `WinHttpGetProxyForUrl` and is checked for non-null.
                let proxy_str = unsafe { from_wide_ptr(info.raw.lpsz_proxy, MAX_WIN32_WIDE_LEN) }
                    .unwrap_or_default();
                let hops = parse_winhttp_proxy_list(&proxy_str, scheme)?;
                return Ok(PacResolution {
                    hops,
                    source: PacSource::PacScript,
                });
            }
            Ok(PacResolution {
                hops: vec![ProxyHop::Direct],
                source: PacSource::PacScript,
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
                detail: "WinHttpGetProxyForUrlEx failed".to_owned(),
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
                if let Some(ref sess) = state.session {
                    sess.reset_autoproxy();
                } else {
                    state.pending_service_reset = true;
                }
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
                    let sess = WinHttpSession::open()?;
                    if state.pending_service_reset {
                        sess.reset_autoproxy();
                        state.pending_service_reset = false;
                    }
                    state.session = Some(sess);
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
                    let sess = WinHttpSession::open()?;
                    if state.pending_service_reset {
                        sess.reset_autoproxy();
                        state.pending_service_reset = false;
                    }
                    state.session = Some(sess);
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
    use pacgate_core::error::PacError;
    use pacgate_core::traits::ProxyHop;

    use super::{
        ParsedWinHttpEntry, SCHEME_HTTP, SCHEME_HTTPS, SCHEME_SOCKS, extract_scheme_and_host,
        translate_proxy_result_entries,
    };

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

    #[test]
    fn translates_mixed_proxy_and_direct_result_entries_and_rejects_unsupported_schemes() {
        let hops = translate_proxy_result_entries(&[
            ParsedWinHttpEntry {
                is_proxy: true,
                proxy_scheme: SCHEME_HTTP,
                host: Some("proxy.corp.example".to_owned()),
                port: 8080,
            },
            ParsedWinHttpEntry {
                is_proxy: true,
                proxy_scheme: SCHEME_HTTP,
                host: Some("backup.corp.example".to_owned()),
                port: 0,
            },
            ParsedWinHttpEntry {
                is_proxy: false,
                proxy_scheme: 0,
                host: None,
                port: 0,
            },
        ])
        .expect("mixed proxy + direct");
        assert_eq!(
            hops,
            vec![
                ProxyHop::HttpProxy {
                    host: "proxy.corp.example".to_owned(),
                    port: 8080,
                },
                ProxyHop::HttpProxy {
                    host: "backup.corp.example".to_owned(),
                    port: 80,
                },
                ProxyHop::Direct,
            ]
        );

        assert_eq!(
            translate_proxy_result_entries(&[]).expect("empty -> direct"),
            vec![ProxyHop::Direct]
        );

        for (scheme, label) in [(SCHEME_SOCKS, "SOCKS"), (SCHEME_HTTPS, "HTTPS")] {
            let err = translate_proxy_result_entries(&[ParsedWinHttpEntry {
                is_proxy: true,
                proxy_scheme: scheme,
                host: Some("10.0.0.1".to_owned()),
                port: 1080,
            }])
            .expect_err("unsupported proxy scheme must be rejected");
            assert_eq!(err, PacError::UnsupportedProxyScheme(label.to_owned()));
        }
    }
}
