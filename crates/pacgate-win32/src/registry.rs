// SPDX-License-Identifier: Apache-2.0

//! Read-only Windows GPO policy loader (`HKLM\SOFTWARE\Policies\pacgate`) via `advapi32.dll`.
//!
//! Missing policy keys return `Ok(None)` so standard defaults + CLI flags apply.
//! Malformed or corrupted values under an existing policy key fail closed with [`PolicyError`].

#[cfg(any(windows, test))]
use pacgate_core::error::PolicyError;
#[cfg(test)]
use pacgate_core::policy::{OffVpnPolicy, parse_port_list};
#[cfg(any(windows, test))]
use pacgate_core::proxy_pin::{ProxyPinRule, parse_proxy_pin_list};

/// Registry subkey under `HKEY_LOCAL_MACHINE`.
pub const HKLM_POLICY_SUBKEY: &str = r"SOFTWARE\Policies\pacgate";

/// Parses a `REG_DWORD` `WpadEnabled` flag strictly (`0` or `1`).
#[cfg(any(windows, test))]
pub(crate) fn parse_dword_bool(field: &'static str, raw: u32) -> Result<bool, PolicyError> {
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(PolicyError::InvalidConfigValue {
            field,
            detail: format!("expected 0 or 1, got {other}"),
        }),
    }
}

/// Parses a `REG_DWORD` TCP port (`1..=65535`).
#[cfg(any(windows, test))]
pub(crate) fn parse_dword_port(raw: u32) -> Result<u16, PolicyError> {
    if raw == 0 || raw > u32::from(u16::MAX) {
        return Err(PolicyError::InvalidConfigValue {
            field: "ListenPort",
            detail: format!("port {raw} out of range 1..=65535"),
        });
    }
    Ok(raw as u16)
}

/// Parses `AllowedProxies` from either a `REG_MULTI_SZ` list of entries or a delimited `REG_SZ`.
#[cfg(any(windows, test))]
pub(crate) fn parse_allowed_proxies_entries(
    entries: &[String],
) -> Result<Vec<ProxyPinRule>, PolicyError> {
    let mut rules = Vec::new();
    for entry in entries {
        for rule in parse_proxy_pin_list(entry)? {
            rules.push(rule);
        }
    }
    Ok(rules)
}

/// Helper for cross-platform tests verifying registry string parsers.
#[cfg(test)]
pub(crate) fn parse_registry_fields(
    off_vpn: Option<&str>,
    ports: Option<&str>,
) -> Result<(Option<OffVpnPolicy>, Option<Vec<u16>>), PolicyError> {
    let off_vpn_parsed = match off_vpn {
        Some(s) => Some(OffVpnPolicy::parse(s)?),
        None => None,
    };
    let ports_parsed = match ports {
        Some(s) => Some(parse_port_list(s)?),
        None => None,
    };
    Ok((off_vpn_parsed, ports_parsed))
}

#[cfg(windows)]
mod platform {
    use std::ptr;

    use pacgate_core::error::PolicyError;
    use pacgate_core::log::LogLevel;
    use pacgate_core::policy::{HklmPolicyOverrides, OffVpnPolicy, parse_port_list};
    use pacgate_core::proxy_pin::{ProxyPinRule, parse_proxy_pin_list};
    use pacgate_core::traits::PolicyStore;

    use super::{
        HKLM_POLICY_SUBKEY, parse_allowed_proxies_entries, parse_dword_bool, parse_dword_port,
    };
    use crate::ffi::win::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, HKEY_LOCAL_MACHINE, HKey, KEY_READ,
        KEY_WOW64_64KEY, REG_DWORD, REG_MULTI_SZ, REG_SZ, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };
    use crate::ffi::{bytes_to_u16_le, decode_reg_multi_sz, decode_reg_sz, to_wide_nul};

    const MAX_REG_VALUE_BYTES: u32 = 65_536;

    /// RAII guard closing an opened `HKEY` via `RegCloseKey`.
    struct RegKeyGuard {
        handle: HKey,
    }

    impl RegKeyGuard {
        fn open_hklm_readonly(subkey: &str) -> Result<Option<Self>, PolicyError> {
            let wide =
                to_wide_nul(subkey).map_err(|e| PolicyError::PolicyStoreFailure(e.to_owned()))?;
            let mut handle: HKey = ptr::null_mut();
            // SAFETY: `HKEY_LOCAL_MACHINE` is a predefined root handle, `wide` is NUL-terminated
            // UTF-16, and `handle` is a valid out-pointer.
            let status = unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    wide.as_ptr(),
                    0,
                    KEY_READ | KEY_WOW64_64KEY,
                    &mut handle,
                )
            };
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if status != ERROR_SUCCESS || handle.is_null() {
                return Err(PolicyError::PolicyStoreFailure(format!(
                    "RegOpenKeyExW(HKLM\\{subkey}) failed with Win32 error {status}"
                )));
            }
            Ok(Some(Self { handle }))
        }

        fn query_raw(&self, name: &'static str) -> Result<Option<(u32, Vec<u8>)>, PolicyError> {
            let wide_name =
                to_wide_nul(name).map_err(|e| PolicyError::PolicyStoreFailure(e.to_owned()))?;
            let mut value_type: u32 = 0;
            let mut size: u32 = 0;

            // SAFETY: Querying required byte size with null data buffer per Win32 docs.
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
                return Err(PolicyError::PolicyStoreFailure(format!(
                    "RegQueryValueExW('{name}') size query failed with Win32 error {status}"
                )));
            }
            if size > MAX_REG_VALUE_BYTES {
                return Err(PolicyError::InvalidConfigValue {
                    field: name,
                    detail: format!("registry value exceeds {MAX_REG_VALUE_BYTES} bytes"),
                });
            }

            let mut buf = vec![0u8; usize::try_from(size).unwrap_or(0)];
            let mut actual_size = size;
            // SAFETY: `buf` has capacity and length `actual_size`, and `self.handle` is open.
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
            if status2 != ERROR_SUCCESS {
                return Err(PolicyError::PolicyStoreFailure(format!(
                    "RegQueryValueExW('{name}') data read failed with Win32 error {status2}"
                )));
            }
            let actual_len = usize::try_from(actual_size).unwrap_or(0).min(buf.len());
            buf.truncate(actual_len);
            Ok(Some((value_type, buf)))
        }

        fn read_dword(&self, name: &'static str) -> Result<Option<u32>, PolicyError> {
            let Some((ty, bytes)) = self.query_raw(name)? else {
                return Ok(None);
            };
            if ty != REG_DWORD || bytes.len() != 4 {
                return Err(PolicyError::InvalidConfigValue {
                    field: name,
                    detail: format!(
                        "expected 4-byte REG_DWORD, got type {ty} ({} bytes)",
                        bytes.len()
                    ),
                });
            }
            let b0 = bytes.first().copied().unwrap_or(0);
            let b1 = bytes.get(1).copied().unwrap_or(0);
            let b2 = bytes.get(2).copied().unwrap_or(0);
            let b3 = bytes.get(3).copied().unwrap_or(0);
            Ok(Some(u32::from_le_bytes([b0, b1, b2, b3])))
        }

        fn read_sz(&self, name: &'static str) -> Result<Option<String>, PolicyError> {
            let Some((ty, bytes)) = self.query_raw(name)? else {
                return Ok(None);
            };
            if ty != REG_SZ {
                return Err(PolicyError::InvalidConfigValue {
                    field: name,
                    detail: format!("expected REG_SZ (type 1), got type {ty}"),
                });
            }
            let units =
                bytes_to_u16_le(&bytes).map_err(|detail| PolicyError::InvalidConfigValue {
                    field: name,
                    detail: detail.to_owned(),
                })?;
            Ok(Some(decode_reg_sz(&units)))
        }

        fn read_allowed_proxies(&self) -> Result<Option<Vec<ProxyPinRule>>, PolicyError> {
            let Some((ty, bytes)) = self.query_raw("AllowedProxies")? else {
                return Ok(None);
            };
            let units =
                bytes_to_u16_le(&bytes).map_err(|detail| PolicyError::InvalidConfigValue {
                    field: "AllowedProxies",
                    detail: detail.to_owned(),
                })?;
            match ty {
                REG_SZ => {
                    let s = decode_reg_sz(&units);
                    Ok(Some(parse_proxy_pin_list(&s)?))
                }
                REG_MULTI_SZ => {
                    let entries = decode_reg_multi_sz(&units);
                    Ok(Some(parse_allowed_proxies_entries(&entries)?))
                }
                other => Err(PolicyError::InvalidConfigValue {
                    field: "AllowedProxies",
                    detail: format!("expected REG_SZ or REG_MULTI_SZ, got type {other}"),
                }),
            }
        }
    }

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` was opened by `RegOpenKeyExW` and is closed once.
                let _ = unsafe { RegCloseKey(self.handle) };
                self.handle = ptr::null_mut();
            }
        }
    }

    /// Reads centrally administered policy from `HKLM\SOFTWARE\Policies\pacgate`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinHklmPolicyStore;

    impl WinHklmPolicyStore {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl PolicyStore for WinHklmPolicyStore {
        fn load_hklm_policy(&self) -> Result<Option<HklmPolicyOverrides>, PolicyError> {
            let Some(key) = RegKeyGuard::open_hklm_readonly(HKLM_POLICY_SUBKEY)? else {
                return Ok(None);
            };

            let listen_port = match key.read_dword("ListenPort")? {
                Some(raw) => Some(parse_dword_port(raw)?),
                None => None,
            };
            let off_vpn_policy = match key.read_sz("OffVpnPolicy")? {
                Some(raw) => Some(OffVpnPolicy::parse(&raw)?),
                None => None,
            };
            let allowed_proxies = key.read_allowed_proxies()?;
            let allowed_connect_ports = match key.read_sz("AllowedConnectPorts")? {
                Some(raw) => Some(parse_port_list(&raw)?),
                None => None,
            };
            let wpad_enabled = match key.read_dword("WpadEnabled")? {
                Some(raw) => Some(parse_dword_bool("WpadEnabled", raw)?),
                None => None,
            };
            let max_connections = match key.read_dword("MaxConnections")? {
                Some(raw) if raw == 0 || raw > 65_535 => {
                    return Err(PolicyError::InvalidConfigValue {
                        field: "MaxConnections",
                        detail: format!("expected 1..=65535, got {raw}"),
                    });
                }
                Some(raw) => Some(usize::try_from(raw).unwrap_or(256)),
                None => None,
            };
            let idle_timeout_secs = match key.read_dword("IdleTimeoutSecs")? {
                Some(0) => {
                    return Err(PolicyError::InvalidConfigValue {
                        field: "IdleTimeoutSecs",
                        detail: "must be >= 1 second".to_owned(),
                    });
                }
                Some(raw) => Some(u64::from(raw)),
                None => None,
            };
            let log_level = match key.read_sz("LogLevel")? {
                Some(raw) => Some(LogLevel::parse(&raw)?),
                None => None,
            };

            Ok(Some(HklmPolicyOverrides {
                listen_port,
                off_vpn_policy,
                allowed_proxies,
                allowed_connect_ports,
                wpad_enabled,
                max_connections,
                idle_timeout_secs,
                log_level,
            }))
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use pacgate_core::error::PolicyError;
    use pacgate_core::policy::HklmPolicyOverrides;
    use pacgate_core::traits::PolicyStore;

    /// Non-Windows stub returning `Ok(None)` (no HKLM registry on non-Windows hosts).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinHklmPolicyStore;

    impl WinHklmPolicyStore {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl PolicyStore for WinHklmPolicyStore {
        fn load_hklm_policy(&self) -> Result<Option<HklmPolicyOverrides>, PolicyError> {
            Ok(None)
        }
    }
}

pub use platform::WinHklmPolicyStore;

#[cfg(test)]
mod tests {
    use pacgate_core::policy::OffVpnPolicy;

    use super::{
        parse_allowed_proxies_entries, parse_dword_bool, parse_dword_port, parse_registry_fields,
    };

    #[test]
    fn validates_dword_bool_and_port_ranges() {
        assert!(!parse_dword_bool("WpadEnabled", 0).expect("0"));
        assert!(parse_dword_bool("WpadEnabled", 1).expect("1"));
        assert!(parse_dword_bool("WpadEnabled", 2).is_err());

        assert_eq!(parse_dword_port(3128).expect("port"), 3128);
        assert!(parse_dword_port(0).is_err());
        assert!(parse_dword_port(70_000).is_err());
    }

    #[test]
    fn parses_allowed_proxies_from_multi_sz_and_delimited_strings() {
        let entries = vec![
            ".corp.example".to_owned(),
            "10.20.0.0/16; 192.0.2.10".to_owned(),
        ];
        let rules = parse_allowed_proxies_entries(&entries).expect("pins");
        assert_eq!(rules.len(), 3);
        assert!(parse_allowed_proxies_entries(&["*.bad".to_owned()]).is_err());
    }

    #[test]
    fn parses_off_vpn_and_port_list_registry_strings() {
        let (off, ports) =
            parse_registry_fields(Some("fail-closed"), Some("443, 80, 8443")).expect("fields");
        assert_eq!(off, Some(OffVpnPolicy::FailClosed));
        assert_eq!(ports, Some(vec![443, 80, 8443]));
        assert!(parse_registry_fields(Some("bogus"), None).is_err());
    }
}
