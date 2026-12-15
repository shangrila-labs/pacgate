// SPDX-License-Identifier: Apache-2.0

//! Isolated Win32 FFI boundary for `pacgate`.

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
