// SPDX-License-Identifier: Apache-2.0

//! Raw Win32 FFI bindings, ABI-verified structs, and bounded UTF-16 helpers.
//!
//! All `unsafe` Win32 declarations for `pacgate` are centralized in this module so they can
//! be audited in one place (`ANSSI-PA-074` R40, R44, R46).

/// Maximum UTF-16 code units read from any Win32 output string pointer to prevent
/// unbounded scans on corrupted buffers.
#[cfg(windows)]
pub const MAX_WIN32_WIDE_LEN: usize = 32_768;

/// Encodes a Rust UTF-8 string into a NUL-terminated Windows UTF-16 buffer.
///
/// Rejects strings containing embedded NUL characters to prevent C-string truncation.
#[cfg(any(windows, test))]
pub fn to_wide_nul(input: &str) -> Result<Vec<u16>, &'static str> {
    if input.contains('\0') {
        return Err("string contains interior NUL character");
    }
    let mut wide: Vec<u16> = input.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Decodes a Windows `REG_SZ` UTF-16 slice, trimming any trailing NUL terminators.
#[cfg(any(windows, test))]
#[must_use]
pub fn decode_reg_sz(units: &[u16]) -> String {
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    let slice = units.get(..end).unwrap_or(&[]);
    String::from_utf16_lossy(slice)
}

/// Decodes a Windows `REG_MULTI_SZ` UTF-16 slice (NUL-separated, double-NUL-terminated)
/// into individual non-empty strings.
#[cfg(any(windows, test))]
#[must_use]
pub fn decode_reg_multi_sz(units: &[u16]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    while start < units.len() {
        let Some(tail) = units.get(start..) else {
            break;
        };
        let rel_end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
        if rel_end == 0 {
            break;
        }
        if let Some(segment) = tail.get(..rel_end) {
            let s = String::from_utf16_lossy(segment);
            if !s.trim().is_empty() {
                out.push(s);
            }
        }
        start = start.saturating_add(rel_end).saturating_add(1);
    }
    out
}

/// Converts a raw byte buffer returned by `RegQueryValueExW` for a UTF-16 string value
/// into a `Vec<u16>` (little-endian), rejecting odd byte lengths.
#[cfg(any(windows, test))]
pub fn bytes_to_u16_le(bytes: &[u8]) -> Result<Vec<u16>, &'static str> {
    if bytes.len() % 2 != 0 {
        return Err("odd byte length for UTF-16 registry value");
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let lo = chunk.first().copied().unwrap_or(0);
        let hi = chunk.get(1).copied().unwrap_or(0);
        units.push(u16::from_le_bytes([lo, hi]));
    }
    Ok(units)
}

/// Converts a UTF-16 slice (typically NUL-terminated) into little-endian bytes for
/// `RegSetValueExW` (`REG_SZ` / `REG_EXPAND_SZ`).
#[cfg(any(windows, test))]
#[must_use]
pub fn u16_to_le_bytes(units: &[u16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(units.len().saturating_mul(2));
    for &unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Safely reads a NUL-terminated UTF-16 string pointer returned by a Win32 API up to `max_units`.
///
/// Returns `None` if `ptr` is null (`ANSSI-PA-074 R40`) or points to an empty string.
///
/// # Safety
/// If `ptr` is non-null, it must be properly aligned for `u16` and valid for reads up to
/// and including the terminating `0u16` (or `max_units` elements).
#[cfg(windows)]
pub unsafe fn from_wide_ptr(ptr: *const u16, max_units: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < max_units {
        // SAFETY: Caller guarantees `ptr` is aligned and valid up to the NUL terminator
        // (or `max_units`), and `len` stays strictly below `max_units`.
        let unit = unsafe { *ptr.add(len) };
        if unit == 0 {
            break;
        }
        len = len.saturating_add(1);
    }
    if len == 0 {
        return None;
    }
    // SAFETY: `ptr` is non-null, aligned, and valid for `len` `u16` code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(slice))
}

#[cfg(windows)]
pub mod win {
    //! Windows-only `#[repr(C)]` types, constants, ABI assertions, and OS DLL imports.

    /// Opaque handle backing WinHTTP `HINTERNET` (`ANSSI-PA-074 R44`).
    #[repr(C)]
    pub struct OpaqueHInternet {
        _private: [u8; 0],
    }

    /// Typed opaque WinHTTP handle (never raw `*mut c_void`).
    pub type HInternet = *mut OpaqueHInternet;

    /// Opaque handle backing Windows Registry `HKEY` (`ANSSI-PA-074 R44`).
    #[repr(C)]
    pub struct OpaqueHKey {
        _private: [u8; 0],
    }

    /// Typed opaque Windows Registry handle.
    pub type HKey = *mut OpaqueHKey;

    /// Opaque handle backing Win32 window handle `HWND` (`ANSSI-PA-074 R44`).
    #[repr(C)]
    pub struct OpaqueHWnd {
        _private: [u8; 0],
    }

    /// Typed opaque Windows window handle (never raw `*mut c_void`).
    pub type HWnd = *mut OpaqueHWnd;

    /// Opaque handle backing Win32 kernel object `HANDLE` (`ANSSI-PA-074 R44`).
    #[repr(C)]
    pub struct OpaqueHandle {
        _private: [u8; 0],
    }

    /// Typed opaque Windows kernel handle (never raw `*mut c_void`).
    pub type KernelHandle = *mut OpaqueHandle;

    /// Predefined `INVALID_HANDLE_VALUE` (`(HANDLE)(LONG_PTR)-1`).
    pub const INVALID_HANDLE_VALUE: KernelHandle = usize::MAX as KernelHandle;

    /// Predefined `HKEY_CURRENT_USER` pseudo-handle (`((HKEY)(ULONG_PTR)((LONG)0x80000001))`).
    /// Must be sign-extended to `0xFFFF_FFFF_8000_0001` on 64-bit Windows (`winreg.h`).
    const HKEY_CURRENT_USER_BITS: usize = (0x8000_0001_u32 as i32 as isize) as usize;
    pub const HKEY_CURRENT_USER: HKey = HKEY_CURRENT_USER_BITS as HKey;

    /// Predefined `HKEY_LOCAL_MACHINE` pseudo-handle (`((HKEY)(ULONG_PTR)((LONG)0x80000002))`).
    /// Must be sign-extended to `0xFFFF_FFFF_8000_0002` on 64-bit Windows (`winreg.h`).
    const HKEY_LOCAL_MACHINE_BITS: usize = (0x8000_0002_u32 as i32 as isize) as usize;
    pub const HKEY_LOCAL_MACHINE: HKey = HKEY_LOCAL_MACHINE_BITS as HKey;

    /// Predefined `HWND_BROADCAST` pseudo-handle (`(HWND)0xffff`).
    pub const HWND_BROADCAST: HWnd = 0xFFFF_usize as HWnd;

    #[cfg(target_arch = "x86_64")]
    const _: () = {
        assert!(HKEY_CURRENT_USER_BITS == 0xFFFF_FFFF_8000_0001);
        assert!(HKEY_LOCAL_MACHINE_BITS == 0xFFFF_FFFF_8000_0002);
    };

    // --- WinHTTP constants ---
    pub const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
    pub const WINHTTP_ACCESS_TYPE_NAMED_PROXY: u32 = 3;
    pub const WINHTTP_FLAG_ASYNC: u32 = 0x1000_0000;

    pub const WINHTTP_AUTOPROXY_AUTO_DETECT: u32 = 0x0000_0001;
    pub const WINHTTP_AUTOPROXY_CONFIG_URL: u32 = 0x0000_0002;
    pub const WINHTTP_AUTOPROXY_RUN_INPROCESS: u32 = 0x0001_0000;
    pub const WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY: u32 = 0x0002_0000;

    pub const WINHTTP_AUTO_DETECT_TYPE_DHCP: u32 = 0x0000_0001;
    pub const WINHTTP_AUTO_DETECT_TYPE_DNS_A: u32 = 0x0000_0002;

    pub const WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: u32 = 0x0020_0000;
    pub const WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE: u32 = 0x0100_0000;

    pub const WINHTTP_RESET_ALL: u32 = 0x0000_FFFF;
    pub const WINHTTP_RESET_OUT_OF_PROC: u32 = 0x0002_0000;

    pub const ERROR_IO_PENDING: u32 = 997;

    pub const ERROR_WINHTTP_TIMEOUT: u32 = 12_002;
    pub const ERROR_WINHTTP_LOGIN_FAILURE: u32 = 12_015;
    pub const ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT: u32 = 12_166;
    pub const ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT: u32 = 12_167;
    pub const ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR: u32 = 12_178;
    pub const ERROR_WINHTTP_AUTODETECTION_FAILED: u32 = 12_180;

    // --- DNS constants ---
    pub const DNS_TYPE_CNAME: u16 = 0x0005;
    pub const DNS_QUERY_STANDARD: u32 = 0x0000_0000;
    pub const DNS_FREE_RECORD_LIST: i32 = 1;
    pub const DNS_ERROR_RCODE_NAME_ERROR: i32 = 9_003;
    pub const DNS_INFO_NO_RECORDS: i32 = 9_501;

    // --- SSPI constants ---
    pub const SECPKG_CRED_OUTBOUND: u32 = 0x0000_0002;
    pub const SECURITY_NATIVE_DREP: u32 = 0x0000_0010;
    pub const SECBUFFER_VERSION: u32 = 0;
    pub const SECBUFFER_TOKEN: u32 = 2;

    pub const SEC_WINNT_AUTH_IDENTITY_VERSION: u32 = 0x0200;
    pub const SEC_WINNT_AUTH_IDENTITY_UNICODE: u32 = 0x0002;

    // Note: ISC_REQ_DELEGATE (0x1) is intentionally omitted (Kerberos delegation forbidden).
    pub const ISC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
    pub const ISC_REQ_CONNECTION: u32 = 0x0000_0800;

    pub const SEC_E_OK: i32 = 0;
    pub const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312;
    pub const SEC_I_COMPLETE_NEEDED: i32 = 0x0009_0313;
    pub const SEC_I_COMPLETE_AND_CONTINUE: i32 = 0x0009_0314;

    pub const SEC_E_TARGET_UNKNOWN: i32 = 0x8009_0303_u32 as i32;
    pub const SEC_E_LOGON_DENIED: i32 = 0x8009_030C_u32 as i32;
    pub const SEC_E_NO_CREDENTIALS: i32 = 0x8009_030E_u32 as i32;

    // --- Registry, Shell Broadcast & File Move constants ---
    pub const KEY_SET_VALUE: u32 = 0x0002;
    pub const KEY_READ: u32 = 0x0002_0019;
    pub const KEY_WOW64_64KEY: u32 = 0x0100;
    pub const REG_OPTION_NON_VOLATILE: u32 = 0;
    pub const ERROR_SUCCESS: u32 = 0;
    pub const ERROR_FILE_NOT_FOUND: u32 = 2;
    pub const ERROR_ACCESS_DENIED: u32 = 5;
    pub const ERROR_MORE_DATA: u32 = 234;
    pub const ERROR_TIMEOUT: u32 = 1_460;
    pub const REG_SZ: u32 = 1;
    pub const REG_EXPAND_SZ: u32 = 2;
    pub const REG_DWORD: u32 = 4;
    pub const REG_MULTI_SZ: u32 = 7;

    pub const WM_SETTINGCHANGE: u32 = 0x001A;
    pub const SMTO_ABORTIFHUNG: u32 = 0x0002;
    pub const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x0000_0004;

    // --- Console control events & process supervision ---
    pub const CTRL_C_EVENT: u32 = 0;
    pub const CTRL_BREAK_EVENT: u32 = 1;
    pub const CTRL_CLOSE_EVENT: u32 = 2;
    pub const CTRL_LOGOFF_EVENT: u32 = 5;
    pub const CTRL_SHUTDOWN_EVENT: u32 = 6;
    pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    pub const INFINITE: u32 = 0xFFFF_FFFF;
    pub const WAIT_OBJECT_0: u32 = 0;

    /// Win32 `FILETIME`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct FileTime {
        pub dw_low_date_time: u32,
        pub dw_high_date_time: u32,
    }

    /// Win32 `PROCESSENTRY32W` (`tlhelp32.h`).
    #[repr(C)]
    pub struct ProcessEntry32W {
        pub dw_size: u32,
        pub cnt_usage: u32,
        pub th32_process_id: u32,
        pub th32_default_heap_id: usize,
        pub th32_module_id: u32,
        pub cnt_threads: u32,
        pub th32_parent_process_id: u32,
        pub pc_pri_class_base: i32,
        pub dw_flags: u32,
        pub sz_exe_file: [u16; 260],
    }

    /// Win32 `WINHTTP_CURRENT_USER_IE_PROXY_CONFIG`.
    #[repr(C)]
    pub struct WinHttpCurrentUserIeProxyConfig {
        pub f_auto_detect: i32,
        pub lpsz_auto_config_url: *mut u16,
        pub lpsz_proxy: *mut u16,
        pub lpsz_proxy_bypass: *mut u16,
    }

    /// Win32 `WINHTTP_AUTOPROXY_OPTIONS`.
    #[repr(C)]
    pub struct WinHttpAutoProxyOptions {
        pub dw_flags: u32,
        pub dw_auto_detect_flags: u32,
        pub lpsz_auto_config_url: *const u16,
        pub lpv_reserved: *mut u8,
        pub dw_reserved: u32,
        pub f_auto_logon_if_challenged: i32,
    }

    /// Win32 `WINHTTP_PROXY_INFO`.
    #[repr(C)]
    pub struct WinHttpProxyInfo {
        pub dw_access_type: u32,
        pub lpsz_proxy: *mut u16,
        pub lpsz_proxy_bypass: *mut u16,
    }

    /// Win32 `WINHTTP_ASYNC_RESULT`.
    #[repr(C)]
    pub struct WinHttpAsyncResult {
        pub dw_result: usize,
        pub dw_error: u32,
    }

    /// Win32 `WINHTTP_PROXY_RESULT_ENTRY`.
    #[repr(C)]
    pub struct WinHttpProxyResultEntry {
        pub f_proxy: i32,
        pub f_bypass: i32,
        pub proxy_scheme: i32,
        pub pwsz_proxy: *mut u16,
        pub proxy_port: u16,
    }

    /// Win32 `WINHTTP_PROXY_RESULT`.
    #[repr(C)]
    pub struct WinHttpProxyResult {
        pub c_entries: u32,
        pub p_entries: *mut WinHttpProxyResultEntry,
    }

    /// Win32 `WINHTTP_STATUS_CALLBACK`.
    pub type WinHttpStatusCallback = unsafe extern "system" fn(
        h_internet: HInternet,
        dw_context: usize,
        dw_internet_status: u32,
        lpv_status_information: *const u8,
        dw_status_information_length: u32,
    );

    /// Prefix of Win32 `DNS_RECORDW` sufficient to traverse linked records and read `Data.CNAME`.
    ///
    /// Never allocated by Rust; only read from `DnsQuery_W` output pointers and freed via
    /// `DnsRecordListFree`.
    #[repr(C)]
    pub struct DnsRecordW {
        pub p_next: *mut DnsRecordW,
        pub p_name: *mut u16,
        pub w_type: u16,
        pub w_data_length: u16,
        pub flags: u32,
        pub dw_ttl: u32,
        pub dw_reserved: u32,
        pub data_cname_host: *mut u16,
    }

    /// Win32 `SecHandle` (`CredHandle` / `CtxtHandle`). Copy-only; never `Drop` (`ANSSI-PA-074 R46`).
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct SecHandle {
        pub dw_lower: usize,
        pub dw_upper: usize,
    }

    /// Win32 `TimeStamp` / `SECURITY_INTEGER`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct TimeStamp {
        pub low_part: u32,
        pub high_part: i32,
    }

    /// Win32 `SecBuffer`.
    #[repr(C)]
    pub struct SecBuffer {
        pub cb_buffer: u32,
        pub buffer_type: u32,
        pub pv_buffer: *mut u8,
    }

    /// Win32 `SecBufferDesc`.
    #[repr(C)]
    pub struct SecBufferDesc {
        pub ul_version: u32,
        pub c_buffers: u32,
        pub p_buffers: *mut SecBuffer,
    }

    /// Win32 `SEC_WINNT_AUTH_IDENTITY_EXW`.
    #[repr(C)]
    pub struct SecWinntAuthIdentityExW {
        pub version: u32,
        pub length: u32,
        pub user: *const u16,
        pub user_length: u32,
        pub domain: *const u16,
        pub domain_length: u32,
        pub password: *const u16,
        pub password_length: u32,
        pub flags: u32,
        pub package_list: *const u16,
        pub package_list_length: u32,
    }

    // Compile-time x86_64 MSVC ABI layout assertions verifying exact byte sizes and offsets
    // against Microsoft Windows SDK headers (`winhttp.h`, `windns.h`, `sspi.h`, `tlhelp32.h`).
    #[cfg(target_arch = "x86_64")]
    const _: () = {
        use core::mem::{offset_of, size_of};

        assert!(size_of::<FileTime>() == 8);
        assert!(size_of::<ProcessEntry32W>() == 568);
        assert!(offset_of!(ProcessEntry32W, th32_process_id) == 8);
        assert!(offset_of!(ProcessEntry32W, th32_default_heap_id) == 16);
        assert!(offset_of!(ProcessEntry32W, th32_parent_process_id) == 32);
        assert!(offset_of!(ProcessEntry32W, sz_exe_file) == 44);

        assert!(size_of::<WinHttpCurrentUserIeProxyConfig>() == 32);
        assert!(offset_of!(WinHttpCurrentUserIeProxyConfig, f_auto_detect) == 0);
        assert!(offset_of!(WinHttpCurrentUserIeProxyConfig, lpsz_auto_config_url) == 8);
        assert!(offset_of!(WinHttpCurrentUserIeProxyConfig, lpsz_proxy) == 16);
        assert!(offset_of!(WinHttpCurrentUserIeProxyConfig, lpsz_proxy_bypass) == 24);

        assert!(size_of::<WinHttpAutoProxyOptions>() == 32);
        assert!(offset_of!(WinHttpAutoProxyOptions, dw_flags) == 0);
        assert!(offset_of!(WinHttpAutoProxyOptions, dw_auto_detect_flags) == 4);
        assert!(offset_of!(WinHttpAutoProxyOptions, lpsz_auto_config_url) == 8);
        assert!(offset_of!(WinHttpAutoProxyOptions, lpv_reserved) == 16);
        assert!(offset_of!(WinHttpAutoProxyOptions, dw_reserved) == 24);
        assert!(offset_of!(WinHttpAutoProxyOptions, f_auto_logon_if_challenged) == 28);

        assert!(size_of::<WinHttpProxyInfo>() == 24);
        assert!(offset_of!(WinHttpProxyInfo, dw_access_type) == 0);
        assert!(offset_of!(WinHttpProxyInfo, lpsz_proxy) == 8);
        assert!(offset_of!(WinHttpProxyInfo, lpsz_proxy_bypass) == 16);

        assert!(size_of::<WinHttpAsyncResult>() == 16);
        assert!(offset_of!(WinHttpAsyncResult, dw_result) == 0);
        assert!(offset_of!(WinHttpAsyncResult, dw_error) == 8);

        assert!(size_of::<WinHttpProxyResultEntry>() == 32);
        assert!(offset_of!(WinHttpProxyResultEntry, f_proxy) == 0);
        assert!(offset_of!(WinHttpProxyResultEntry, f_bypass) == 4);
        assert!(offset_of!(WinHttpProxyResultEntry, proxy_scheme) == 8);
        assert!(offset_of!(WinHttpProxyResultEntry, pwsz_proxy) == 16);
        assert!(offset_of!(WinHttpProxyResultEntry, proxy_port) == 24);

        assert!(size_of::<WinHttpProxyResult>() == 16);
        assert!(offset_of!(WinHttpProxyResult, c_entries) == 0);
        assert!(offset_of!(WinHttpProxyResult, p_entries) == 8);

        assert!(offset_of!(DnsRecordW, p_next) == 0);
        assert!(offset_of!(DnsRecordW, p_name) == 8);
        assert!(offset_of!(DnsRecordW, w_type) == 16);
        assert!(offset_of!(DnsRecordW, w_data_length) == 18);
        assert!(offset_of!(DnsRecordW, flags) == 20);
        assert!(offset_of!(DnsRecordW, dw_ttl) == 24);
        assert!(offset_of!(DnsRecordW, dw_reserved) == 28);
        assert!(offset_of!(DnsRecordW, data_cname_host) == 32);

        assert!(size_of::<SecHandle>() == 16);
        assert!(size_of::<TimeStamp>() == 8);
        assert!(size_of::<SecBuffer>() == 16);
        assert!(offset_of!(SecBuffer, pv_buffer) == 8);
        assert!(size_of::<SecBufferDesc>() == 16);
        assert!(offset_of!(SecBufferDesc, p_buffers) == 8);

        assert!(size_of::<SecWinntAuthIdentityExW>() == 72);
        assert!(offset_of!(SecWinntAuthIdentityExW, version) == 0);
        assert!(offset_of!(SecWinntAuthIdentityExW, length) == 4);
        assert!(offset_of!(SecWinntAuthIdentityExW, user) == 8);
        assert!(offset_of!(SecWinntAuthIdentityExW, user_length) == 16);
        assert!(offset_of!(SecWinntAuthIdentityExW, domain) == 24);
        assert!(offset_of!(SecWinntAuthIdentityExW, domain_length) == 32);
        assert!(offset_of!(SecWinntAuthIdentityExW, password) == 40);
        assert!(offset_of!(SecWinntAuthIdentityExW, password_length) == 48);
        assert!(offset_of!(SecWinntAuthIdentityExW, flags) == 52);
        assert!(offset_of!(SecWinntAuthIdentityExW, package_list) == 56);
        assert!(offset_of!(SecWinntAuthIdentityExW, package_list_length) == 64);
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GetLastError() -> u32;
        pub fn SetLastError(dw_err_code: u32);
        pub fn GlobalFree(hmem: *mut u16) -> *mut u16;
        pub fn CloseHandle(h_object: KernelHandle) -> i32;
        pub fn GetCurrentProcess() -> KernelHandle;
        pub fn GetCurrentProcessId() -> u32;
        pub fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> KernelHandle;
        pub fn Process32FirstW(h_snapshot: KernelHandle, lppe: *mut ProcessEntry32W) -> i32;
        pub fn Process32NextW(h_snapshot: KernelHandle, lppe: *mut ProcessEntry32W) -> i32;
        pub fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> KernelHandle;
        pub fn QueryFullProcessImageNameW(
            h_process: KernelHandle,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        pub fn GetProcessTimes(
            h_process: KernelHandle,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        pub fn WaitForSingleObject(h_handle: KernelHandle, dw_milliseconds: u32) -> u32;
        pub fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
        pub fn SetConsoleCtrlHandler(
            handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
        pub fn GetUserDefaultUILanguage() -> u16;
    }

    #[link(name = "winhttp")]
    unsafe extern "system" {
        pub fn WinHttpOpen(
            psz_agent_w: *const u16,
            dw_access_type: u32,
            psz_proxy_w: *const u16,
            psz_proxy_bypass_w: *const u16,
            dw_flags: u32,
        ) -> HInternet;
        pub fn WinHttpCloseHandle(h_internet: HInternet) -> i32;
        pub fn WinHttpSetStatusCallback(
            h_internet: HInternet,
            lpfn_internet_callback: Option<WinHttpStatusCallback>,
            dw_notification_flags: u32,
            dw_reserved: usize,
        ) -> *const u8;
        pub fn WinHttpGetIEProxyConfigForCurrentUser(
            p_proxy_config: *mut WinHttpCurrentUserIeProxyConfig,
        ) -> i32;
        pub fn WinHttpGetProxyForUrl(
            h_session: HInternet,
            lpcwsz_url: *const u16,
            p_auto_proxy_options: *const WinHttpAutoProxyOptions,
            p_proxy_info: *mut WinHttpProxyInfo,
        ) -> i32;
        pub fn WinHttpCreateProxyResolver(h_session: HInternet, ph_resolver: *mut HInternet)
        -> u32;
        pub fn WinHttpGetProxyForUrlEx(
            h_resolver: HInternet,
            pcwsz_url: *const u16,
            p_auto_proxy_options: *const WinHttpAutoProxyOptions,
            p_context: usize,
        ) -> u32;
        pub fn WinHttpGetProxyResult(
            h_resolver: HInternet,
            p_proxy_result: *mut WinHttpProxyResult,
        ) -> u32;
        pub fn WinHttpFreeProxyResult(p_proxy_result: *mut WinHttpProxyResult);
        pub fn WinHttpResetAutoProxy(h_session: HInternet, dw_flags: u32) -> u32;
    }

    #[link(name = "dnsapi")]
    unsafe extern "system" {
        pub fn DnsQuery_W(
            psz_name: *const u16,
            w_type: u16,
            options: u32,
            p_extra: *mut u8,
            pp_query_results: *mut *mut DnsRecordW,
            p_reserved: *mut u8,
        ) -> i32;
        pub fn DnsRecordListFree(p_record_list: *mut DnsRecordW, free_type: i32);
    }

    #[link(name = "secur32")]
    unsafe extern "system" {
        pub fn AcquireCredentialsHandleW(
            psz_principal: *const u16,
            psz_package: *const u16,
            f_credential_use: u32,
            pv_logon_id: *const u8,
            p_auth_data: *const SecWinntAuthIdentityExW,
            p_get_key_fn: *const u8,
            pv_get_key_argument: *const u8,
            ph_credential: *mut SecHandle,
            pts_expiry: *mut TimeStamp,
        ) -> i32;
        pub fn InitializeSecurityContextW(
            ph_credential: *mut SecHandle,
            ph_context: *mut SecHandle,
            psz_target_name: *const u16,
            f_context_req: u32,
            reserved1: u32,
            target_data_rep: u32,
            p_input: *mut SecBufferDesc,
            reserved2: u32,
            ph_new_context: *mut SecHandle,
            p_output: *mut SecBufferDesc,
            pf_context_attr: *mut u32,
            pts_expiry: *mut TimeStamp,
        ) -> i32;
        pub fn FreeCredentialsHandle(ph_credential: *mut SecHandle) -> i32;
        pub fn DeleteSecurityContext(ph_context: *mut SecHandle) -> i32;
        pub fn FreeContextBuffer(pv_context_buffer: *mut u8) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        pub fn RegOpenKeyExW(
            hkey: HKey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut HKey,
        ) -> u32;
        pub fn RegCreateKeyExW(
            hkey: HKey,
            lp_sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const u8,
            phk_result: *mut HKey,
            lpdw_disposition: *mut u32,
        ) -> u32;
        pub fn RegQueryValueExW(
            hkey: HKey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> u32;
        pub fn RegSetValueExW(
            hkey: HKey,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> u32;
        pub fn RegDeleteValueW(hkey: HKey, lp_value_name: *const u16) -> u32;
        pub fn RegCloseKey(hkey: HKey) -> u32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        pub fn SendMessageTimeoutW(
            h_wnd: HWnd,
            msg: u32,
            w_param: usize,
            l_param: isize,
            fu_flags: u32,
            u_timeout: u32,
            lpdw_result: *mut usize,
        ) -> isize;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        bytes_to_u16_le, decode_reg_multi_sz, decode_reg_sz, to_wide_nul, u16_to_le_bytes,
    };

    #[test]
    fn to_wide_nul_encodes_and_rejects_interior_nul() {
        let wide = to_wide_nul("Negotiate").expect("wide");
        assert_eq!(wide.last(), Some(&0));
        assert_eq!(decode_reg_sz(&wide), "Negotiate");
        assert!(to_wide_nul("bad\0str").is_err());
    }

    #[test]
    fn decode_reg_multi_sz_splits_double_nul_strings() {
        let mut buf: Vec<u16> = ".corp.example".encode_utf16().collect();
        buf.push(0);
        buf.extend("10.0.0.0/8".encode_utf16());
        buf.push(0);
        buf.push(0);
        assert_eq!(
            decode_reg_multi_sz(&buf),
            vec![".corp.example", "10.0.0.0/8"]
        );
    }

    #[test]
    fn bytes_to_u16_le_rejects_odd_length_and_decodes_pairs() {
        assert!(bytes_to_u16_le(&[0x41]).is_err());
        let units = bytes_to_u16_le(&[0x41, 0x00, 0x42, 0x00, 0x00, 0x00]).expect("le");
        assert_eq!(decode_reg_sz(&units), "AB");
        let roundtrip = u16_to_le_bytes(&units);
        assert_eq!(roundtrip, vec![0x41, 0x00, 0x42, 0x00, 0x00, 0x00]);
    }
}
