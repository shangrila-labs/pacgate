// SPDX-License-Identifier: Apache-2.0

//! Pure, `#![forbid(unsafe_code)]` self-contained installer, uninstaller, and health-check
//! domain logic for `pacgate`.
//!
//! All Windows registry, Task Scheduler, and WSL side effects are abstracted behind
//! small traits (`UserEnvStore`, `TaskScheduler`, `WslController`) so the entire setup
//! engine is deterministically verified on Linux CI.

pub mod env_block;
pub mod manifest;
pub mod task_xml;
pub mod wslconfig;

use crate::error::SetupError;

/// Default Windows Task Scheduler name for the per-user headless logon task.
pub const DEFAULT_TASK_NAME: &str = "pacgate";

/// Default loopback bypass entries ensured in `NO_PROXY` so local OAuth callbacks
/// (such as desktop apps redirecting to `http://127.0.0.1:<port>`) stay direct.
pub const DEFAULT_NO_PROXY_ENTRIES: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Strategy for selecting `networkingMode` in `%USERPROFILE%\.wslconfig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WslNetworkingChoice {
    /// Auto-detect host IPv6 status: select `consomme` when IPv6 is disabled, otherwise
    /// preserve an existing `consomme`/`mirrored` setting or default to `mirrored`.
    #[default]
    Auto,
    /// Explicitly set `networkingMode=consomme`.
    Consomme,
    /// Explicitly set `networkingMode=mirrored`.
    Mirrored,
    /// Leave any existing `networkingMode` untouched.
    Keep,
}

impl WslNetworkingChoice {
    /// Parses a CLI `--wsl-networking-mode` value (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, SetupError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "consomme" => Ok(Self::Consomme),
            "mirrored" => Ok(Self::Mirrored),
            "keep" => Ok(Self::Keep),
            other => Err(SetupError::InvalidNetworkingMode(other.to_owned())),
        }
    }

    /// Returns the canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Consomme => "consomme",
            Self::Mirrored => "mirrored",
            Self::Keep => "keep",
        }
    }
}

/// Which WSL2 Linux distribution(s) `pacgate install` should configure.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum WslDistroTarget {
    /// Configure only the default user WSL distribution (skipping internal utility distros).
    #[default]
    DefaultOnly,
    /// Configure a single named WSL distribution.
    Named(String),
    /// Configure all installed non-internal user WSL distributions.
    All,
}

impl WslDistroTarget {
    /// Parses a CLI `--wsl-distro` value (`all` or a validated distro name).
    pub fn parse(raw: &str) -> Result<Self, SetupError> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return Ok(Self::All);
        }
        env_block::validate_wsl_distro_name(trimmed)?;
        Ok(Self::Named(trimmed.to_owned()))
    }
}

/// Summary of an installed WSL distribution reported by `wsl.exe -l -v`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDistroInfo {
    pub name: String,
    pub is_default: bool,
    pub version: u8,
}

/// Windows Registry string storage type for `HKCU\Environment` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvValueKind {
    /// `REG_SZ` (literal string).
    Sz,
    /// `REG_EXPAND_SZ` (unexpanded `%VAR%` references preserved, required for `Path`).
    ExpandSz,
}

/// A single entry read from or written to `HKCU\Environment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvEntry {
    pub value: String,
    pub kind: EnvValueKind,
}

/// Observed state of the per-user `pacgate` Scheduled Task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskState {
    NotInstalled,
    Ready,
    Running,
    Disabled,
    Unknown(String),
}

/// Platform boundary for reading/updating per-user Windows environment variables
/// (`HKCU\Environment`) and read-only host IPv6 detection.
pub trait UserEnvStore {
    fn get_var(&self, name: &str) -> Result<Option<EnvEntry>, SetupError>;
    fn set_var(&self, name: &str, entry: &EnvEntry) -> Result<(), SetupError>;
    fn delete_var(&self, name: &str) -> Result<(), SetupError>;
    fn broadcast_change(&self) -> Result<(), SetupError>;
    fn is_host_ipv6_disabled(&self) -> Result<bool, SetupError>;
}

/// Platform boundary for managing the per-user headless Windows Scheduled Task.
pub trait TaskScheduler {
    fn query_task(&self, name: &str) -> Result<TaskState, SetupError>;
    fn create_task_from_xml(&self, name: &str, xml: &str) -> Result<(), SetupError>;
    fn start_task(&self, name: &str) -> Result<(), SetupError>;
    fn stop_task(&self, name: &str) -> Result<(), SetupError>;
    fn delete_task(&self, name: &str) -> Result<(), SetupError>;
}

/// Platform boundary for discovering and configuring WSL2 Linux distributions.
pub trait WslController {
    fn is_available(&self) -> bool;
    fn list_distros(&self) -> Result<Vec<WslDistroInfo>, SetupError>;
    fn apply_distro_proxy(&self, distro: &str, port: u16) -> Result<(), SetupError>;
    fn remove_distro_proxy(&self, distro: &str) -> Result<(), SetupError>;
    fn check_distro_proxy(&self, distro: &str, port: u16) -> Result<bool, SetupError>;
    fn shutdown_wsl(&self) -> Result<(), SetupError>;
}

/// Formats the canonical local loopback proxy URL for `port`.
#[must_use]
pub fn loopback_proxy_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

#[cfg(test)]
mod tests {
    use super::{WslDistroTarget, WslNetworkingChoice, loopback_proxy_url};

    #[test]
    fn parses_networking_choice_and_distro_targets() {
        assert_eq!(
            WslNetworkingChoice::parse("AUTO").expect("auto"),
            WslNetworkingChoice::Auto
        );
        assert_eq!(
            WslNetworkingChoice::parse("consomme").expect("consomme"),
            WslNetworkingChoice::Consomme
        );
        assert_eq!(
            WslNetworkingChoice::parse("mirrored").expect("mirrored"),
            WslNetworkingChoice::Mirrored
        );
        assert_eq!(
            WslNetworkingChoice::parse("keep").expect("keep"),
            WslNetworkingChoice::Keep
        );
        assert!(WslNetworkingChoice::parse("nat").is_err());

        assert_eq!(
            WslDistroTarget::parse("ALL").expect("all"),
            WslDistroTarget::All
        );
        assert_eq!(
            WslDistroTarget::parse("Ubuntu-26.04").expect("ubuntu"),
            WslDistroTarget::Named("Ubuntu-26.04".to_owned())
        );
        assert!(WslDistroTarget::parse("--exec").is_err());
        assert_eq!(loopback_proxy_url(3128), "http://127.0.0.1:3128");
    }
}
