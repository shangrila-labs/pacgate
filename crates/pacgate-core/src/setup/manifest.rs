// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency `install-state.ini` manifest for reversible `pacgate uninstall`
//! and state-preserving in-place upgrades.
//!
//! Stores strictly non-sensitive setup metadata (never Kerberos tickets, tokens,
//! passwords, or unrelated environment variables — `ANSSI LOG §2.1`).

use std::fmt::Write as _;

use crate::error::SetupError;
use crate::policy::UserAgentMode;

use super::EnvValueKind;
use super::env_block::validate_wsl_distro_name;
use super::wslconfig::WslConfigSnapshot;

/// Current schema version written into `install-state.ini`.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Upper bound on tracked pending/managed proxy ports in `install-state.ini`.
const MAX_MANAGED_PROXY_PORTS: usize = 64;

/// Upper bound on tracked pending PATH migration directories in `install-state.ini`.
const MAX_PENDING_PATH_DIRS: usize = 64;

/// Persisted record of what `pacgate install` modified so `pacgate uninstall`
/// reverts only `pacgate`'s changes — even after multiple upgrades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallManifest {
    pub schema: u32,
    pub installed_exe: String,
    pub port: u16,
    /// Configured upstream `User-Agent` mode passed to the Scheduled Task (defaults to `Forward`).
    pub user_agent_mode: UserAgentMode,
    /// Loopback proxy ports written (or in-flight during an interrupted port upgrade) to
    /// `HKCU\Environment` (`HTTP_PROXY`/`HTTPS_PROXY`), so uninstall cleanly reverts all
    /// managed endpoints even across chained interrupted port changes.
    pub managed_proxy_ports: Vec<u16>,
    pub path_added_dir: Option<String>,
    /// Destination directories staged in-flight across chained interrupted `--install-dir`
    /// PATH migrations so every potentially applied directory remains tracked until a
    /// replacement `HKCU\Environment\Path` write succeeds and commits.
    pub pending_path_added_dirs: Vec<String>,
    pub env_managed: bool,
    pub orig_http_proxy: Option<String>,
    pub orig_http_proxy_kind: Option<EnvValueKind>,
    pub orig_https_proxy: Option<String>,
    pub orig_https_proxy_kind: Option<EnvValueKind>,
    pub orig_no_proxy: Option<String>,
    pub orig_no_proxy_kind: Option<EnvValueKind>,
    pub wslconfig_managed: bool,
    pub wslconfig_snapshot: WslConfigSnapshot,
    pub configured_wsl_distros: Vec<String>,
    /// Last proxy port successfully applied across all `configured_wsl_distros`.
    /// Remains at the prior port until every managed WSL distro finishes migrating.
    pub wsl_configured_port: Option<u16>,
}

impl InstallManifest {
    /// Serializes this manifest into deterministic `key=value` INI lines.
    pub fn serialize(&self) -> Result<String, SetupError> {
        if self.port == 0 {
            return Err(SetupError::InvalidPort(self.port));
        }
        if let Some(0) = self.wsl_configured_port {
            return Err(SetupError::InvalidPort(0));
        }
        if self.managed_proxy_ports.len() > MAX_MANAGED_PROXY_PORTS {
            return Err(SetupError::ManifestCorrupt(format!(
                "managed_proxy_ports exceeds cap ({MAX_MANAGED_PROXY_PORTS})"
            )));
        }
        if self.pending_path_added_dirs.len() > MAX_PENDING_PATH_DIRS {
            return Err(SetupError::ManifestCorrupt(format!(
                "pending_path_added_dir exceeds cap ({MAX_PENDING_PATH_DIRS})"
            )));
        }
        for &p in &self.managed_proxy_ports {
            if p == 0 {
                return Err(SetupError::InvalidPort(0));
            }
        }
        for d in &self.configured_wsl_distros {
            validate_wsl_distro_name(d)?;
        }

        let mut out = String::with_capacity(512);
        let _ = writeln!(out, "# pacgate install manifest (managed by pacgate)");
        let _ = writeln!(out, "schema={}", self.schema);
        write_escaped_kv(&mut out, "installed_exe", &self.installed_exe)?;
        let _ = writeln!(out, "port={}", self.port);
        if self.user_agent_mode == UserAgentMode::Curl {
            let _ = writeln!(out, "user_agent_mode={}", self.user_agent_mode.as_str());
        }
        if !self.managed_proxy_ports.is_empty() {
            let joined = self
                .managed_proxy_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let _ = writeln!(out, "managed_proxy_ports={joined}");
        }
        if let Some(ref dir) = self.path_added_dir {
            write_escaped_kv(&mut out, "path_added_dir", dir)?;
        }
        for dir in &self.pending_path_added_dirs {
            write_escaped_kv(&mut out, "pending_path_added_dir", dir)?;
        }
        let _ = writeln!(out, "env_managed={}", self.env_managed);
        if let Some(ref v) = self.orig_http_proxy {
            write_escaped_kv(&mut out, "orig_http_proxy", v)?;
        }
        if let Some(kind) = self.orig_http_proxy_kind {
            let _ = writeln!(out, "orig_http_proxy_kind={}", env_kind_as_str(kind));
        }
        if let Some(ref v) = self.orig_https_proxy {
            write_escaped_kv(&mut out, "orig_https_proxy", v)?;
        }
        if let Some(kind) = self.orig_https_proxy_kind {
            let _ = writeln!(out, "orig_https_proxy_kind={}", env_kind_as_str(kind));
        }
        if let Some(ref v) = self.orig_no_proxy {
            write_escaped_kv(&mut out, "orig_no_proxy", v)?;
        }
        if let Some(kind) = self.orig_no_proxy_kind {
            let _ = writeln!(out, "orig_no_proxy_kind={}", env_kind_as_str(kind));
        }
        let _ = writeln!(out, "wslconfig_managed={}", self.wslconfig_managed);
        let _ = writeln!(out, "wslconfig_existed={}", self.wslconfig_snapshot.existed);
        let _ = writeln!(
            out,
            "wsl_managed_networking_mode={}",
            self.wslconfig_snapshot.managed_networking_mode
        );
        if let Some(ref v) = self.wslconfig_snapshot.orig_networking_mode {
            write_escaped_kv(&mut out, "orig_wsl_networking_mode", v)?;
        }
        if let Some(ref v) = self.wslconfig_snapshot.orig_dns_tunneling {
            write_escaped_kv(&mut out, "orig_wsl_dns_tunneling", v)?;
        }
        if let Some(ref v) = self.wslconfig_snapshot.orig_auto_proxy {
            write_escaped_kv(&mut out, "orig_wsl_auto_proxy", v)?;
        }
        if !self.configured_wsl_distros.is_empty() {
            let joined = self.configured_wsl_distros.join(",");
            write_escaped_kv(&mut out, "configured_wsl_distros", &joined)?;
        }
        if let Some(wsl_port) = self.wsl_configured_port {
            let _ = writeln!(out, "wsl_configured_port={wsl_port}");
        }
        Ok(out)
    }

    /// Parses an `install-state.ini` file strictly, rejecting unknown schemas or malformed values.
    pub fn parse(raw: &str) -> Result<Self, SetupError> {
        let mut schema: Option<u32> = None;
        let mut installed_exe: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut user_agent_mode = UserAgentMode::Forward;
        let mut managed_proxy_ports: Vec<u16> = Vec::new();
        let mut path_added_dir: Option<String> = None;
        let mut pending_path_added_dirs: Vec<String> = Vec::new();
        let mut env_managed = false;
        let mut orig_http_proxy: Option<String> = None;
        let mut orig_http_proxy_kind: Option<EnvValueKind> = None;
        let mut orig_https_proxy: Option<String> = None;
        let mut orig_https_proxy_kind: Option<EnvValueKind> = None;
        let mut orig_no_proxy: Option<String> = None;
        let mut orig_no_proxy_kind: Option<EnvValueKind> = None;
        let mut wslconfig_managed = false;
        let mut wslconfig_existed = false;
        let mut wsl_managed_networking_mode = true;
        let mut orig_wsl_networking_mode: Option<String> = None;
        let mut orig_wsl_dns_tunneling: Option<String> = None;
        let mut orig_wsl_auto_proxy: Option<String> = None;
        let mut configured_wsl_distros: Vec<String> = Vec::new();
        let mut wsl_configured_port: Option<u16> = None;

        for (line_no, raw_line) in raw.lines().enumerate() {
            let line = raw_line.trim_end_matches('\r').trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, raw_val)) = line.split_once('=') else {
                return Err(SetupError::ManifestCorrupt(format!(
                    "line {} missing '='",
                    line_no.saturating_add(1)
                )));
            };
            let key = key.trim();
            let val = unescape_val(raw_val)?;
            match key {
                "schema" => {
                    let parsed = val.parse::<u32>().map_err(|_| {
                        SetupError::ManifestCorrupt(format!("invalid schema '{val}'"))
                    })?;
                    if parsed != MANIFEST_SCHEMA_VERSION {
                        return Err(SetupError::ManifestCorrupt(format!(
                            "unsupported manifest schema {parsed}"
                        )));
                    }
                    schema = Some(parsed);
                }
                "installed_exe" => installed_exe = Some(val),
                "port" => {
                    let p = val.parse::<u16>().map_err(|_| {
                        SetupError::ManifestCorrupt(format!("invalid port '{val}'"))
                    })?;
                    if p == 0 {
                        return Err(SetupError::InvalidPort(0));
                    }
                    port = Some(p);
                }
                "user_agent_mode" => {
                    user_agent_mode = UserAgentMode::parse(&val).map_err(|_| {
                        SetupError::ManifestCorrupt(format!("invalid user_agent_mode '{val}'"))
                    })?;
                }
                "managed_proxy_ports" => {
                    managed_proxy_ports.clear();
                    for part in val.split(',') {
                        let trimmed = part.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let p = trimmed.parse::<u16>().map_err(|_| {
                            SetupError::ManifestCorrupt(format!(
                                "invalid managed_proxy_ports entry '{trimmed}'"
                            ))
                        })?;
                        if p == 0 {
                            return Err(SetupError::InvalidPort(0));
                        }
                        if !managed_proxy_ports.contains(&p) {
                            if managed_proxy_ports.len() >= MAX_MANAGED_PROXY_PORTS {
                                return Err(SetupError::ManifestCorrupt(format!(
                                    "managed_proxy_ports exceeds cap ({MAX_MANAGED_PROXY_PORTS})"
                                )));
                            }
                            managed_proxy_ports.push(p);
                        }
                    }
                }
                "path_added_dir" => path_added_dir = Some(val),
                "pending_path_added_dir" => {
                    if !val.is_empty()
                        && !pending_path_added_dirs
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(&val))
                    {
                        if pending_path_added_dirs.len() >= MAX_PENDING_PATH_DIRS {
                            return Err(SetupError::ManifestCorrupt(format!(
                                "pending_path_added_dir exceeds cap ({MAX_PENDING_PATH_DIRS})"
                            )));
                        }
                        pending_path_added_dirs.push(val);
                    }
                }
                "env_managed" => env_managed = parse_bool(&val, key)?,
                "orig_http_proxy" => orig_http_proxy = Some(val),
                "orig_http_proxy_kind" => orig_http_proxy_kind = Some(parse_env_kind(&val, key)?),
                "orig_https_proxy" => orig_https_proxy = Some(val),
                "orig_https_proxy_kind" => orig_https_proxy_kind = Some(parse_env_kind(&val, key)?),
                "orig_no_proxy" => orig_no_proxy = Some(val),
                "orig_no_proxy_kind" => orig_no_proxy_kind = Some(parse_env_kind(&val, key)?),
                "wslconfig_managed" => wslconfig_managed = parse_bool(&val, key)?,
                "wslconfig_existed" => wslconfig_existed = parse_bool(&val, key)?,
                "wsl_managed_networking_mode" => {
                    wsl_managed_networking_mode = parse_bool(&val, key)?;
                }
                "orig_wsl_networking_mode" => orig_wsl_networking_mode = Some(val),
                "orig_wsl_dns_tunneling" => orig_wsl_dns_tunneling = Some(val),
                "orig_wsl_auto_proxy" => orig_wsl_auto_proxy = Some(val),
                "configured_wsl_distros" => {
                    configured_wsl_distros.clear();
                    for part in val.split(',') {
                        let d = part.trim();
                        if !d.is_empty() {
                            validate_wsl_distro_name(d)?;
                            if !configured_wsl_distros
                                .iter()
                                .any(|e| e.eq_ignore_ascii_case(d))
                            {
                                configured_wsl_distros.push(d.to_owned());
                            }
                        }
                    }
                }
                "wsl_configured_port" => {
                    let p = val.parse::<u16>().map_err(|_| {
                        SetupError::ManifestCorrupt(format!("invalid wsl_configured_port '{val}'"))
                    })?;
                    if p == 0 {
                        return Err(SetupError::InvalidPort(0));
                    }
                    wsl_configured_port = Some(p);
                }
                _ => {
                    // Forward-compatible: ignore unknown keys from newer patch versions.
                }
            }
        }

        let schema = schema
            .ok_or_else(|| SetupError::ManifestCorrupt("missing 'schema' field".to_owned()))?;
        let installed_exe = installed_exe.ok_or_else(|| {
            SetupError::ManifestCorrupt("missing 'installed_exe' field".to_owned())
        })?;
        let port =
            port.ok_or_else(|| SetupError::ManifestCorrupt("missing 'port' field".to_owned()))?;

        Ok(Self {
            schema,
            installed_exe,
            port,
            user_agent_mode,
            managed_proxy_ports,
            path_added_dir,
            pending_path_added_dirs,
            env_managed,
            orig_http_proxy,
            orig_http_proxy_kind,
            orig_https_proxy,
            orig_https_proxy_kind,
            orig_no_proxy,
            orig_no_proxy_kind,
            wslconfig_managed,
            wslconfig_snapshot: WslConfigSnapshot {
                existed: wslconfig_existed,
                managed_networking_mode: wsl_managed_networking_mode,
                orig_networking_mode: orig_wsl_networking_mode,
                orig_dns_tunneling: orig_wsl_dns_tunneling,
                orig_auto_proxy: orig_wsl_auto_proxy,
            },
            configured_wsl_distros,
            wsl_configured_port,
        })
    }

    /// Merges a new install run on top of an existing manifest during an in-place upgrade,
    /// preserving the original pre-pacgate baseline snapshots so `pacgate uninstall` always
    /// restores the user's original machine state.
    #[must_use]
    pub fn merge_for_upgrade(&self, next: &Self) -> Self {
        let mut distros = self.configured_wsl_distros.clone();
        for d in &next.configured_wsl_distros {
            if !distros.iter().any(|e| e.eq_ignore_ascii_case(d)) {
                distros.push(d.clone());
            }
        }

        let (
            env_managed,
            orig_http_proxy,
            orig_http_proxy_kind,
            orig_https_proxy,
            orig_https_proxy_kind,
            orig_no_proxy,
            orig_no_proxy_kind,
        ) = if self.env_managed {
            (
                true,
                self.orig_http_proxy.clone(),
                self.orig_http_proxy_kind,
                self.orig_https_proxy.clone(),
                self.orig_https_proxy_kind,
                self.orig_no_proxy.clone(),
                self.orig_no_proxy_kind,
            )
        } else {
            (
                next.env_managed,
                next.orig_http_proxy.clone(),
                next.orig_http_proxy_kind,
                next.orig_https_proxy.clone(),
                next.orig_https_proxy_kind,
                next.orig_no_proxy.clone(),
                next.orig_no_proxy_kind,
            )
        };

        let (wslconfig_managed, wslconfig_snapshot) = if self.wslconfig_managed {
            let mut snap = self.wslconfig_snapshot.clone();
            if !snap.managed_networking_mode && next.wslconfig_snapshot.managed_networking_mode {
                snap.managed_networking_mode = true;
                snap.orig_networking_mode = next.wslconfig_snapshot.orig_networking_mode.clone();
            }
            (true, snap)
        } else {
            (next.wslconfig_managed, next.wslconfig_snapshot.clone())
        };

        let path_added_dir = self
            .path_added_dir
            .clone()
            .or_else(|| next.path_added_dir.clone());

        Self {
            schema: MANIFEST_SCHEMA_VERSION,
            installed_exe: next.installed_exe.clone(),
            port: next.port,
            user_agent_mode: next.user_agent_mode,
            managed_proxy_ports: next.managed_proxy_ports.clone(),
            path_added_dir,
            pending_path_added_dirs: next.pending_path_added_dirs.clone(),
            env_managed,
            orig_http_proxy,
            orig_http_proxy_kind,
            orig_https_proxy,
            orig_https_proxy_kind,
            orig_no_proxy,
            orig_no_proxy_kind,
            wslconfig_managed,
            wslconfig_snapshot,
            configured_wsl_distros: distros,
            wsl_configured_port: next.wsl_configured_port.or(self.wsl_configured_port),
        }
    }
}

const fn env_kind_as_str(kind: EnvValueKind) -> &'static str {
    match kind {
        EnvValueKind::Sz => "sz",
        EnvValueKind::ExpandSz => "expand_sz",
    }
}

fn parse_env_kind(val: &str, key: &str) -> Result<EnvValueKind, SetupError> {
    match val {
        "sz" => Ok(EnvValueKind::Sz),
        "expand_sz" => Ok(EnvValueKind::ExpandSz),
        other => Err(SetupError::ManifestCorrupt(format!(
            "invalid env value kind '{other}' for '{key}'"
        ))),
    }
}

fn parse_bool(val: &str, key: &str) -> Result<bool, SetupError> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(SetupError::ManifestCorrupt(format!(
            "invalid boolean '{other}' for '{key}'"
        ))),
    }
}

fn write_escaped_kv(out: &mut String, key: &str, val: &str) -> Result<(), SetupError> {
    if val.contains('\0') {
        return Err(SetupError::ManifestCorrupt(format!(
            "value for '{key}' contains NUL byte"
        )));
    }
    let _ = write!(out, "{key}=");
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.push('\n');
    Ok(())
}

fn unescape_val(raw: &str) -> Result<String, SetupError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    return Err(SetupError::ManifestCorrupt(format!(
                        "invalid escape '\\{other}'"
                    )));
                }
                None => {
                    return Err(SetupError::ManifestCorrupt(
                        "dangling backslash in manifest value".to_owned(),
                    ));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{InstallManifest, MANIFEST_SCHEMA_VERSION};
    use crate::policy::UserAgentMode;
    use crate::setup::EnvValueKind;
    use crate::setup::wslconfig::WslConfigSnapshot;

    #[test]
    fn manifest_round_trips_windows_paths_and_escapes() {
        let m = InstallManifest {
            schema: MANIFEST_SCHEMA_VERSION,
            installed_exe: r"C:\Users\dev\AppData\Local\Programs\pacgate\pacgate.exe".to_owned(),
            port: 8118,
            user_agent_mode: UserAgentMode::Curl,
            managed_proxy_ports: vec![3128, 8118],
            path_added_dir: Some(r"C:\Users\dev\AppData\Local\Programs\pacgate".to_owned()),
            pending_path_added_dirs: vec![
                r"C:\Users\dev\Applications".to_owned(),
                r"C:\Users\Smith, Alice\pacgate".to_owned(),
            ],
            env_managed: true,
            orig_http_proxy: Some("http://%PROXY_HOST%:8080".to_owned()),
            orig_http_proxy_kind: Some(EnvValueKind::ExpandSz),
            orig_https_proxy: Some("http://old-proxy.local:8080".to_owned()),
            orig_https_proxy_kind: Some(EnvValueKind::Sz),
            orig_no_proxy: Some(".internal.example".to_owned()),
            orig_no_proxy_kind: Some(EnvValueKind::ExpandSz),
            wslconfig_managed: true,
            wslconfig_snapshot: WslConfigSnapshot {
                existed: true,
                managed_networking_mode: true,
                orig_networking_mode: Some("nat".to_owned()),
                orig_dns_tunneling: None,
                orig_auto_proxy: Some("true".to_owned()),
            },
            configured_wsl_distros: vec!["Ubuntu-26.04".to_owned()],
            wsl_configured_port: Some(8118),
        };

        let text = m.serialize().expect("serialize");
        assert!(text.contains("user_agent_mode=curl\n"));
        let parsed = InstallManifest::parse(&text).expect("parse");
        assert_eq!(parsed, m);
    }

    #[test]
    fn merge_for_upgrade_preserves_original_pre_pacgate_baseline() {
        let original = InstallManifest {
            schema: MANIFEST_SCHEMA_VERSION,
            installed_exe: r"C:\Users\dev\AppData\Local\Programs\pacgate\pacgate.exe".to_owned(),
            port: 3128,
            user_agent_mode: UserAgentMode::Forward,
            managed_proxy_ports: vec![3128],
            path_added_dir: Some(r"C:\Users\dev\AppData\Local\Programs\pacgate".to_owned()),
            pending_path_added_dirs: Vec::new(),
            env_managed: true,
            orig_http_proxy: Some("http://%CORP_PROXY%:8080".to_owned()),
            orig_http_proxy_kind: Some(EnvValueKind::ExpandSz),
            orig_https_proxy: None,
            orig_https_proxy_kind: None,
            orig_no_proxy: Some(".corp.local".to_owned()),
            orig_no_proxy_kind: Some(EnvValueKind::Sz),
            wslconfig_managed: true,
            wslconfig_snapshot: WslConfigSnapshot {
                existed: true,
                managed_networking_mode: true,
                orig_networking_mode: Some("nat".to_owned()),
                orig_dns_tunneling: None,
                orig_auto_proxy: Some("true".to_owned()),
            },
            configured_wsl_distros: vec!["Ubuntu-26.04".to_owned()],
            wsl_configured_port: Some(3128),
        };

        // Second install observes pacgate's own 3128 settings as "current"; upgrade merge
        // MUST keep the original pre-pacgate baseline and kinds!
        let second_run = InstallManifest {
            schema: MANIFEST_SCHEMA_VERSION,
            installed_exe: r"C:\Users\dev\AppData\Local\Programs\pacgate\pacgate.exe".to_owned(),
            port: 3129,
            user_agent_mode: UserAgentMode::Curl,
            managed_proxy_ports: vec![3129],
            path_added_dir: None,
            pending_path_added_dirs: Vec::new(),
            env_managed: true,
            orig_http_proxy: Some("http://127.0.0.1:3128".to_owned()),
            orig_http_proxy_kind: Some(EnvValueKind::Sz),
            orig_https_proxy: Some("http://127.0.0.1:3128".to_owned()),
            orig_https_proxy_kind: Some(EnvValueKind::Sz),
            orig_no_proxy: Some(".corp.local,localhost,127.0.0.1,::1".to_owned()),
            orig_no_proxy_kind: Some(EnvValueKind::Sz),
            wslconfig_managed: true,
            wslconfig_snapshot: WslConfigSnapshot {
                existed: true,
                managed_networking_mode: true,
                orig_networking_mode: Some("consomme".to_owned()),
                orig_dns_tunneling: Some("true".to_owned()),
                orig_auto_proxy: Some("false".to_owned()),
            },
            configured_wsl_distros: vec!["ubuntu-26.04".to_owned(), "Debian".to_owned()],
            wsl_configured_port: Some(3129),
        };

        let merged = original.merge_for_upgrade(&second_run);
        assert_eq!(merged.port, 3129);
        assert_eq!(merged.user_agent_mode, UserAgentMode::Curl);
        assert_eq!(merged.path_added_dir, original.path_added_dir);
        assert_eq!(
            merged.orig_http_proxy.as_deref(),
            Some("http://%CORP_PROXY%:8080")
        );
        assert_eq!(merged.orig_http_proxy_kind, Some(EnvValueKind::ExpandSz));
        assert_eq!(merged.orig_no_proxy.as_deref(), Some(".corp.local"));
        assert_eq!(
            merged.wslconfig_snapshot.orig_networking_mode.as_deref(),
            Some("nat")
        );
        assert_eq!(
            merged.configured_wsl_distros,
            vec!["Ubuntu-26.04".to_owned(), "Debian".to_owned()]
        );
    }

    #[test]
    fn rejects_unsupported_schema_and_corrupt_lines() {
        assert!(InstallManifest::parse("schema=99\ninstalled_exe=C:\\a.exe\nport=3128\n").is_err());
        assert!(InstallManifest::parse("not_a_kv_line\n").is_err());
        assert!(InstallManifest::parse("schema=1\ninstalled_exe=C:\\a.exe\nport=0\n").is_err());
        assert!(
            InstallManifest::parse(
                "schema=1\ninstalled_exe=C:\\a.exe\nport=3128\nmanaged_proxy_ports=3128,0\n"
            )
            .is_err()
        );
        assert!(
            InstallManifest::parse(
                "schema=1\ninstalled_exe=C:\\a.exe\nport=3128\norig_http_proxy_kind=binary\n"
            )
            .is_err()
        );
        assert!(
            InstallManifest::parse(
                "schema=1\ninstalled_exe=C:\\a.exe\nport=3128\nuser_agent_mode=edge\n"
            )
            .is_err()
        );
        let legacy = InstallManifest::parse("schema=1\ninstalled_exe=C:\\\\a.exe\nport=3128\n")
            .expect("legacy manifest without user_agent_mode");
        assert_eq!(legacy.user_agent_mode, UserAgentMode::Forward);
    }
}
