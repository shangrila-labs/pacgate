// SPDX-License-Identifier: Apache-2.0

//! Isolated Win32 FFI boundary for `pacgate`.
//!
//! All `unsafe` Win32 OS calls (`winhttp.dll`, `dnsapi.dll`, `secur32.dll`, `advapi32.dll`,
//! `kernel32.dll`, `user32.dll`) live exclusively inside this crate behind safe `pacgate-core`
//! traits and deterministic RAII guards (`ANSSI-PA-074` R16, R27, R40, R44, R46, R49).

pub mod ctrl;
pub mod dns;
mod ffi;
pub mod locale;
pub mod registry;
pub mod sspi;
pub mod sysenv;
pub mod winhttp;

pub use ctrl::{install_ctrl_handler, notify_shutdown_complete, watch_headless_parent_exit};
pub use dns::WinDnsCnameResolver;
pub use locale::{LANG_FRENCH, lang_id_is_french, system_ui_is_french};
pub use registry::{HKLM_POLICY_SUBKEY, WinHklmPolicyStore};
pub use sspi::WinSspiKerberosAuth;
pub use sysenv::{
    HKCU_ENVIRONMENT_SUBKEY, HKLM_TCPIP6_SUBKEY, WinUserEnvStore, schedule_delete_on_reboot,
};
pub use winhttp::WinHttpPacResolver;

/// Human-readable target platform identifier.
#[cfg(windows)]
pub const PLATFORM_NAME: &str = "windows";

/// Human-readable target platform identifier.
#[cfg(not(windows))]
pub const PLATFORM_NAME: &str = "non-windows-stub";

/// Linked core and secret crate identifiers verified at compile time.
pub const WORKSPACE_LINKS: (&str, &str) = (pacgate_core::APP_NAME, pacgate_secret::CRATE_NAME);

#[cfg(test)]
mod tests {
    use super::PLATFORM_NAME;

    #[test]
    fn win32_links_core_and_secret() {
        assert!(!PLATFORM_NAME.is_empty());
        assert_eq!(pacgate_core::APP_NAME, "pacgate");
        assert_eq!(pacgate_secret::CRATE_NAME, "pacgate-secret");
    }
}
