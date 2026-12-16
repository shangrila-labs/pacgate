// SPDX-License-Identifier: Apache-2.0

//! Safe Win32 wrappers for per-user Windows environment management (`HKCU\Environment`),
//! read-only host IPv6 detection (`HKLM\...\Tcpip6\Parameters\DisabledComponents`),
//! `WM_SETTINGCHANGE` broadcast (`user32.dll`), and elevated reboot-delete fallback.
//!
//! Never writes to `HKLM`, never modifies IPv6 settings, and preserves `REG_EXPAND_SZ`
//! value types on `Path` so `%USERPROFILE%` / `%SystemRoot%` expansions stay intact.

/// Per-user environment registry subkey under `HKEY_CURRENT_USER`.
pub const HKCU_ENVIRONMENT_SUBKEY: &str = "Environment";

/// Read-only TCP/IPv6 parameters subkey under `HKEY_LOCAL_MACHINE`.
pub const HKLM_TCPIP6_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters";

/// Registry value name checked for Windows IPv6 disablement.
pub const TCPIP6_DISABLED_COMPONENTS_VALUE: &str = "DisabledComponents";

/// Evaluates whether a Windows `Tcpip6\Parameters\DisabledComponents` `REG_DWORD` bitmask
/// disables IPv6 on non-tunnel network interfaces (which rejects WSL `networkingMode=mirrored`).
///
/// Per Microsoft's `DisabledComponents` specification:
/// - Bit 4 (`0x10`): disables IPv6 on all non-tunnel interfaces (including `0x10`, `0x11`,
///   `0xFF`, and `0xFFFF_FFFF`).
/// - Bit 5 (`0x20`): merely prefers IPv4 over IPv6 in prefix policies (IPv6 remains enabled).
#[must_use]
pub const fn disabled_components_disables_ipv6(value: u32) -> bool {
    (value & 0x10) != 0
}

/// Validates a Windows `HKCU\Environment` variable name (non-empty, no leading/trailing
/// whitespace, no `=`, and no ASCII control characters).
#[cfg(any(windows, test))]
pub(crate) fn validate_env_var_name(name: &str) -> Result<(), pacgate_core::error::SetupError> {
    if name.is_empty()
        || name.trim() != name
        || name
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'=' || b == b'\0')
    {
        return Err(pacgate_core::error::SetupError::EnvStoreFailure(format!(
            "invalid environment variable name '{name}'"
        )));
    }
    Ok(())
}

#[cfg(windows)]
mod platform {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use pacgate_core::error::SetupError;
    use pacgate_core::setup::{EnvEntry, EnvValueKind, UserEnvStore};

    use super::{
        HKCU_ENVIRONMENT_SUBKEY, HKLM_TCPIP6_SUBKEY, TCPIP6_DISABLED_COMPONENTS_VALUE,
        disabled_components_disables_ipv6, validate_env_var_name,
    };
    use crate::ffi::win::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, ERROR_TIMEOUT,
        GetLastError, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKey, HWND_BROADCAST, KEY_READ,
        KEY_SET_VALUE, KEY_WOW64_64KEY, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW, REG_DWORD,
        REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW,
        RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, SMTO_ABORTIFHUNG,
        SendMessageTimeoutW, SetLastError, WM_SETTINGCHANGE,
    };
    use crate::ffi::{bytes_to_u16_le, decode_reg_sz, to_wide_nul, u16_to_le_bytes};

    const MAX_ENV_VALUE_BYTES: u32 = 65_536;
    const BROADCAST_TIMEOUT_MS: u32 = 5_000;

    /// RAII guard closing an opened `HKEY` via `RegCloseKey` (`ANSSI-PA-074 R46`).
    struct RegKeyGuard {
        handle: HKey,
    }

    impl RegKeyGuard {
        fn open(root: HKey, subkey: &str, sam: u32) -> Result<Option<Self>, SetupError> {
            let wide =
                to_wide_nul(subkey).map_err(|e| SetupError::EnvStoreFailure(e.to_owned()))?;
            let mut handle: HKey = ptr::null_mut();
            // SAFETY: `root` is a predefined Windows hive pseudo-handle, `wide` is
            // NUL-terminated UTF-16, and `handle` is a valid out-pointer.
            let status = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, sam, &mut handle) };
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if status != ERROR_SUCCESS || handle.is_null() {
                return Err(SetupError::EnvStoreFailure(format!(
                    "RegOpenKeyExW('{subkey}') failed with Win32 error {status}"
                )));
            }
            Ok(Some(Self { handle }))
        }

        fn create_or_open(root: HKey, subkey: &str, sam: u32) -> Result<Self, SetupError> {
            let wide =
                to_wide_nul(subkey).map_err(|e| SetupError::EnvStoreFailure(e.to_owned()))?;
            let mut handle: HKey = ptr::null_mut();
            let mut disposition: u32 = 0;
            // SAFETY: `root` is a predefined Windows hive pseudo-handle, `wide` is
            // NUL-terminated UTF-16, and out-pointers are valid.
            let status = unsafe {
                RegCreateKeyExW(
                    root,
                    wide.as_ptr(),
                    0,
                    ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    sam,
                    ptr::null(),
                    &mut handle,
                    &mut disposition,
                )
            };
            if status != ERROR_SUCCESS || handle.is_null() {
                return Err(SetupError::EnvStoreFailure(format!(
                    "RegCreateKeyExW('{subkey}') failed with Win32 error {status}"
                )));
            }
            Ok(Self { handle })
        }

        fn query_raw(&self, name: &str) -> Result<Option<(u32, Vec<u8>)>, SetupError> {
            let wide_name =
                to_wide_nul(name).map_err(|e| SetupError::EnvStoreFailure(e.to_owned()))?;
            for _attempt in 0..2 {
                let mut value_type: u32 = 0;
                let mut size: u32 = 0;
                // SAFETY: Size query with null data buffer per Win32 `RegQueryValueExW` docs.
                let status = unsafe {
                    RegQueryValueExW(
                        self.handle,
                        wide_name.as_ptr(),
                        ptr::null_mut(),
                        &mut value_type,
                        ptr::null_mut(),
                        &mut size,
                    )
                };
                if status == ERROR_FILE_NOT_FOUND {
                    return Ok(None);
                }
                if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
                    return Err(SetupError::EnvStoreFailure(format!(
                        "RegQueryValueExW('{name}') size query failed with Win32 error {status}"
                    )));
                }
                if size > MAX_ENV_VALUE_BYTES {
                    return Err(SetupError::EnvStoreFailure(format!(
                        "registry value '{name}' exceeds {MAX_ENV_VALUE_BYTES} bytes"
                    )));
                }

                let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
                let mut actual_size = size;
                // SAFETY: `buf` is valid for `actual_size` writable bytes and `self.handle` is open.
                let status2 = unsafe {
                    RegQueryValueExW(
                        self.handle,
                        wide_name.as_ptr(),
                        ptr::null_mut(),
                        &mut value_type,
                        if buf.is_empty() {
                            ptr::null_mut()
                        } else {
                            buf.as_mut_ptr()
                        },
                        &mut actual_size,
                    )
                };
                if status2 == ERROR_FILE_NOT_FOUND {
                    return Ok(None);
                }
                if status2 == ERROR_MORE_DATA {
                    continue;
                }
                if status2 != ERROR_SUCCESS {
                    return Err(SetupError::EnvStoreFailure(format!(
                        "RegQueryValueExW('{name}') read failed with Win32 error {status2}"
                    )));
                }
                let actual_len = usize::try_from(actual_size).unwrap_or(0).min(buf.len());
                buf.truncate(actual_len);
                return Ok(Some((value_type, buf)));
            }
            Err(SetupError::EnvStoreFailure(format!(
                "RegQueryValueExW('{name}') changed size concurrently during read"
            )))
        }

        fn query_type(&self, name: &str) -> Result<Option<u32>, SetupError> {
            let wide_name =
                to_wide_nul(name).map_err(|e| SetupError::EnvStoreFailure(e.to_owned()))?;
            let mut value_type: u32 = 0;
            let mut size: u32 = 0;
            // SAFETY: Type-only query with null data buffer per Win32 docs.
            let status = unsafe {
                RegQueryValueExW(
                    self.handle,
                    wide_name.as_ptr(),
                    ptr::null_mut(),
                    &mut value_type,
                    ptr::null_mut(),
                    &mut size,
                )
            };
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
                return Err(SetupError::EnvStoreFailure(format!(
                    "RegQueryValueExW('{name}') type query failed with Win32 error {status}"
                )));
            }
            Ok(Some(value_type))
        }

        fn set_string(&self, name: &str, reg_type: u32, value: &str) -> Result<(), SetupError> {
            let wide_name =
                to_wide_nul(name).map_err(|e| SetupError::EnvStoreFailure(e.to_owned()))?;
            let wide_val =
                to_wide_nul(value).map_err(|e| SetupError::EnvStoreFailure(e.to_owned()))?;
            let bytes = u16_to_le_bytes(&wide_val);
            let cb_data = u32::try_from(bytes.len()).map_err(|_| {
                SetupError::EnvStoreFailure(format!("value for '{name}' exceeds u32 byte length"))
            })?;
            if cb_data > MAX_ENV_VALUE_BYTES {
                return Err(SetupError::EnvStoreFailure(format!(
                    "value for '{name}' exceeds {MAX_ENV_VALUE_BYTES} bytes"
                )));
            }
            // SAFETY: `self.handle` is open with `KEY_SET_VALUE`, `wide_name` is NUL-terminated
            // UTF-16, and `bytes` holds `cb_data` valid bytes including the NUL terminator.
            let status = unsafe {
                RegSetValueExW(
                    self.handle,
                    wide_name.as_ptr(),
                    0,
                    reg_type,
                    bytes.as_ptr(),
                    cb_data,
                )
            };
            if status != ERROR_SUCCESS {
                return Err(SetupError::EnvStoreFailure(format!(
                    "RegSetValueExW('{name}') failed with Win32 error {status}"
                )));
            }
            Ok(())
        }

        fn delete_value(&self, name: &str) -> Result<(), SetupError> {
            let wide_name =
                to_wide_nul(name).map_err(|e| SetupError::EnvStoreFailure(e.to_owned()))?;
            // SAFETY: `self.handle` is open with `KEY_SET_VALUE` and `wide_name` is NUL-terminated.
            let status = unsafe { RegDeleteValueW(self.handle, wide_name.as_ptr()) };
            if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
                return Ok(());
            }
            Err(SetupError::EnvStoreFailure(format!(
                "RegDeleteValueW('{name}') failed with Win32 error {status}"
            )))
        }
    }

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` was opened by `RegOpenKeyExW`/`RegCreateKeyExW` and is closed once.
                let _ = unsafe { RegCloseKey(self.handle) };
                self.handle = ptr::null_mut();
            }
        }
    }

    /// Windows `HKCU\Environment` manager and read-only host IPv6 detector.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinUserEnvStore;

    impl WinUserEnvStore {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl UserEnvStore for WinUserEnvStore {
        fn get_var(&self, name: &str) -> Result<Option<EnvEntry>, SetupError> {
            validate_env_var_name(name)?;
            let Some(key) =
                RegKeyGuard::open(HKEY_CURRENT_USER, HKCU_ENVIRONMENT_SUBKEY, KEY_READ)?
            else {
                return Ok(None);
            };
            let Some((reg_type, bytes)) = key.query_raw(name)? else {
                return Ok(None);
            };
            let kind = match reg_type {
                REG_SZ => EnvValueKind::Sz,
                REG_EXPAND_SZ => EnvValueKind::ExpandSz,
                other => {
                    return Err(SetupError::EnvStoreFailure(format!(
                        "unexpected registry type {other} for HKCU\\Environment\\{name}"
                    )));
                }
            };
            let units = bytes_to_u16_le(&bytes).map_err(|e| {
                SetupError::EnvStoreFailure(format!("invalid UTF-16 in '{name}': {e}"))
            })?;
            Ok(Some(EnvEntry {
                value: decode_reg_sz(&units),
                kind,
            }))
        }

        fn set_var(&self, name: &str, entry: &EnvEntry) -> Result<(), SetupError> {
            validate_env_var_name(name)?;
            let key = RegKeyGuard::create_or_open(
                HKEY_CURRENT_USER,
                HKCU_ENVIRONMENT_SUBKEY,
                KEY_READ | KEY_SET_VALUE,
            )?;

            // Never downgrade an existing `REG_EXPAND_SZ` Path entry to `REG_SZ`, so `%VAR%`
            // expansions in unrelated user PATH entries remain intact.
            let mut reg_type = match entry.kind {
                EnvValueKind::Sz => REG_SZ,
                EnvValueKind::ExpandSz => REG_EXPAND_SZ,
            };
            if name.eq_ignore_ascii_case("Path")
                && reg_type == REG_SZ
                && key.query_type(name)? == Some(REG_EXPAND_SZ)
            {
                reg_type = REG_EXPAND_SZ;
            }

            key.set_string(name, reg_type, &entry.value)
        }

        fn delete_var(&self, name: &str) -> Result<(), SetupError> {
            validate_env_var_name(name)?;
            let Some(key) =
                RegKeyGuard::open(HKEY_CURRENT_USER, HKCU_ENVIRONMENT_SUBKEY, KEY_SET_VALUE)?
            else {
                return Ok(());
            };
            key.delete_value(name)
        }

        fn broadcast_change(&self) -> Result<(), SetupError> {
            let wide_env = to_wide_nul("Environment")
                .map_err(|e| SetupError::EnvStoreFailure(e.to_owned()))?;
            let mut result: usize = 0;
            // SAFETY: Per Microsoft docs for `SendMessageTimeoutW`, clear thread-local last error
            // first so a zero return without setting last-error never reads a stale Win32 code.
            unsafe { SetLastError(ERROR_SUCCESS) };
            // SAFETY: `wide_env` is a valid NUL-terminated UTF-16 string ("Environment")
            // living across the synchronous call, and `result` is a valid out-pointer.
            let status = unsafe {
                SendMessageTimeoutW(
                    HWND_BROADCAST,
                    WM_SETTINGCHANGE,
                    0,
                    wide_env.as_ptr() as isize,
                    SMTO_ABORTIFHUNG,
                    BROADCAST_TIMEOUT_MS,
                    &mut result,
                )
            };
            if status != 0 {
                return Ok(());
            }
            // SAFETY: `GetLastError` reads thread-local Win32 error code immediately after failure.
            let err = unsafe { GetLastError() };
            // `ERROR_TIMEOUT` (1460) occurs if any unrelated top-level desktop window is hung;
            // non-hung shells still received the broadcast, so treat timeout as non-fatal.
            if err == ERROR_TIMEOUT || err == ERROR_SUCCESS {
                return Ok(());
            }
            Err(SetupError::EnvStoreFailure(format!(
                "SendMessageTimeoutW(WM_SETTINGCHANGE) failed with Win32 error {err}"
            )))
        }

        fn is_host_ipv6_disabled(&self) -> Result<bool, SetupError> {
            let Some(key) = RegKeyGuard::open(
                HKEY_LOCAL_MACHINE,
                HKLM_TCPIP6_SUBKEY,
                KEY_READ | KEY_WOW64_64KEY,
            )?
            else {
                return Ok(false);
            };
            let Some((reg_type, bytes)) = key.query_raw(TCPIP6_DISABLED_COMPONENTS_VALUE)? else {
                return Ok(false);
            };
            if reg_type != REG_DWORD || bytes.len() != 4 {
                return Err(SetupError::EnvStoreFailure(format!(
                    "expected 4-byte REG_DWORD for {TCPIP6_DISABLED_COMPONENTS_VALUE}, got type {reg_type} ({} bytes)",
                    bytes.len()
                )));
            }
            let b0 = bytes.first().copied().unwrap_or(0);
            let b1 = bytes.get(1).copied().unwrap_or(0);
            let b2 = bytes.get(2).copied().unwrap_or(0);
            let b3 = bytes.get(3).copied().unwrap_or(0);
            let raw = u32::from_le_bytes([b0, b1, b2, b3]);
            Ok(disabled_components_disables_ipv6(raw))
        }
    }

    fn os_str_to_wide_nul(input: &OsStr) -> Result<Vec<u16>, SetupError> {
        let mut wide = Vec::new();
        for unit in input.encode_wide() {
            if unit == 0 {
                return Err(SetupError::Io(
                    "path contains interior NUL character".to_owned(),
                ));
            }
            wide.push(unit);
        }
        if wide.is_empty() {
            return Err(SetupError::Io("path must not be empty".to_owned()));
        }
        wide.push(0);
        Ok(wide)
    }

    /// Requests deletion of `path` on next reboot via `MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)`.
    ///
    /// Returns `Ok(true)` if scheduled (elevated session) or `Ok(false)` when Windows returns
    /// `ERROR_ACCESS_DENIED` for a standard non-admin user (because `PendingFileRenameOperations`
    /// lives in `HKLM`), allowing per-user uninstalls to degrade gracefully without failing.
    pub fn schedule_delete_on_reboot(path: &Path) -> Result<bool, SetupError> {
        let wide = os_str_to_wide_nul(path.as_os_str())?;
        // SAFETY: Clear thread-local last error before calling `MoveFileExW`.
        unsafe { SetLastError(ERROR_SUCCESS) };
        // SAFETY: `wide` is NUL-terminated UTF-16 and `lp_new_file_name` is NULL as documented
        // for `MOVEFILE_DELAY_UNTIL_REBOOT` deletion.
        let ok = unsafe { MoveFileExW(wide.as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
        if ok != 0 {
            return Ok(true);
        }
        // SAFETY: `GetLastError` retrieves the error code from the failed `MoveFileExW` call.
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Ok(false);
        }
        Err(SetupError::Io(format!(
            "MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT) failed with Win32 error {err}"
        )))
    }
}

#[cfg(not(windows))]
mod platform {
    use std::path::Path;

    use pacgate_core::error::SetupError;
    use pacgate_core::setup::{EnvEntry, UserEnvStore};

    /// Non-Windows stub for [`UserEnvStore`] (returns explicit platform errors on writes).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinUserEnvStore;

    impl WinUserEnvStore {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl UserEnvStore for WinUserEnvStore {
        fn get_var(&self, _name: &str) -> Result<Option<EnvEntry>, SetupError> {
            Err(SetupError::EnvStoreFailure(
                "HKCU\\Environment is only available on Windows".to_owned(),
            ))
        }

        fn set_var(&self, _name: &str, _entry: &EnvEntry) -> Result<(), SetupError> {
            Err(SetupError::EnvStoreFailure(
                "HKCU\\Environment is only available on Windows".to_owned(),
            ))
        }

        fn delete_var(&self, _name: &str) -> Result<(), SetupError> {
            Err(SetupError::EnvStoreFailure(
                "HKCU\\Environment is only available on Windows".to_owned(),
            ))
        }

        fn broadcast_change(&self) -> Result<(), SetupError> {
            Err(SetupError::EnvStoreFailure(
                "WM_SETTINGCHANGE broadcast is only available on Windows".to_owned(),
            ))
        }

        fn is_host_ipv6_disabled(&self) -> Result<bool, SetupError> {
            Ok(false)
        }
    }

    /// Non-Windows stub returning `Ok(false)` (no reboot-delete queue outside Windows).
    pub fn schedule_delete_on_reboot(_path: &Path) -> Result<bool, SetupError> {
        Ok(false)
    }
}

pub use platform::{WinUserEnvStore, schedule_delete_on_reboot};

#[cfg(test)]
mod tests {
    use super::{disabled_components_disables_ipv6, validate_env_var_name};

    #[test]
    fn disabled_components_bitmask_distinguishes_disabled_ipv6_from_prefer_ipv4() {
        // Default (0x00), tunnel-only (0x01), and prefer-IPv4 (0x20) keep non-tunnel IPv6 enabled.
        assert!(!disabled_components_disables_ipv6(0x00));
        assert!(!disabled_components_disables_ipv6(0x01));
        assert!(!disabled_components_disables_ipv6(0x20));
        assert!(!disabled_components_disables_ipv6(0x21));

        // Bit 4 (0x10) disables IPv6 on non-tunnel interfaces (including 0x11, 0xFF, 0xFFFF_FFFF).
        assert!(disabled_components_disables_ipv6(0x10));
        assert!(disabled_components_disables_ipv6(0x11));
        assert!(disabled_components_disables_ipv6(0xFF));
        assert!(disabled_components_disables_ipv6(0xFFFF_FFFF));
    }

    #[test]
    fn validates_windows_env_var_names() {
        assert!(validate_env_var_name("HTTP_PROXY").is_ok());
        assert!(validate_env_var_name("Path").is_ok());
        assert!(validate_env_var_name("").is_err());
        assert!(validate_env_var_name(" HTTP_PROXY").is_err());
        assert!(validate_env_var_name("A=B").is_err());
        assert!(validate_env_var_name("BAD\0NAME").is_err());
        assert!(validate_env_var_name("BAD\nNAME").is_err());
    }
}
