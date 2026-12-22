// SPDX-License-Identifier: Apache-2.0

//! Self-contained per-user installer, reversible uninstaller, and health checker
//! (`pacgate install`, `pacgate uninstall`, `pacgate status`).
//!
//! Strictly `#![forbid(unsafe_code)]`: all Windows registry, Task Scheduler, WSL, and
//! loopback probe side effects pass through small safe traits so the entire workflow is
//! deterministically verified on Linux CI.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pacgate_core::error::SetupError;
use pacgate_core::policy::{DEFAULT_CURL_USER_AGENT, ResolvedPolicy, UserAgentMode};
use pacgate_core::setup::env_block::{
    merge_no_proxy, merge_windows_path, remove_windows_path, revert_no_proxy,
    select_target_wsl_distros,
};
use pacgate_core::setup::manifest::{InstallManifest, MANIFEST_SCHEMA_VERSION};
use pacgate_core::setup::task_xml::{
    render_scheduled_task_xml, validate_windows_exe_path, validate_windows_install_dir,
};
use pacgate_core::setup::wslconfig::{
    WslConfigSnapshot, inspect_wslconfig, merge_wslconfig, revert_wslconfig,
};
use pacgate_core::setup::{
    DEFAULT_NO_PROXY_ENTRIES, DEFAULT_TASK_NAME, EnvEntry, EnvValueKind, TaskScheduler, TaskState,
    UserEnvStore, WslController, WslDistroTarget, loopback_proxy_url,
};
use pacgate_core::traits::{CnameResolver, KerberosAuth, PacResolver};
use pacgate_win32::schedule_delete_on_reboot;

use crate::cli::{DEFAULT_DIAGNOSE_URLS, InstallCliOptions, UninstallCliOptions};
use crate::diagnose;
use crate::ui::{
    INCOMPLETE_UNINSTALL_PREFIX, UiLang, WSL_RESTART_FAILED_PREFIX, dot_row, format_wsl_label,
    is_yes_answer, wrapper_verified_from_env,
};

/// Relative filename for the persisted non-sensitive install manifest under `state_dir`.
pub const INSTALL_MANIFEST_FILENAME: &str = "install-state.ini";

/// Relative filename for the installed Windows executable.
pub const INSTALLED_EXE_FILENAME: &str = "pacgate.exe";

/// One-time pre-pacgate `.wslconfig` backup suffix created in `%USERPROFILE%`.
const WSLCONFIG_BACKUP_FILENAME: &str = ".wslconfig.pacgate-backup";

/// Runtime filesystem and identity context for setup commands (injectable for Linux tests).
#[derive(Debug, Clone)]
pub struct SetupContext {
    pub current_exe: PathBuf,
    pub default_install_dir: PathBuf,
    pub state_dir: PathBuf,
    pub user_profile_dir: PathBuf,
    pub task_user_id: String,
    /// Enforce strict local Windows drive path validation (`C:\...`). Always `true` on Windows.
    pub enforce_windows_paths: bool,
    /// Optional Windows-style executable path override used only in cross-platform Linux tests
    /// so Task Scheduler XML generation can be verified on POSIX temp directories.
    pub task_exe_path_override: Option<String>,
    /// Whether stdin is an interactive terminal eligible for `wsl --shutdown` prompts.
    pub is_interactive: bool,
}

impl SetupContext {
    /// Builds the live host `SetupContext` from process/environment metadata.
    pub fn from_host_env() -> Result<Self, SetupError> {
        let current_exe = std::env::current_exe()
            .map_err(|e| SetupError::Io(format!("unable to resolve current executable: {e}")))?;

        #[cfg(windows)]
        let (default_install_dir, state_dir, user_profile_dir, task_user_id) = {
            let local_app_data = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
                SetupError::Io("LOCALAPPDATA environment variable is not set".to_owned())
            })?;
            let user_profile = std::env::var_os("USERPROFILE").ok_or_else(|| {
                SetupError::Io("USERPROFILE environment variable is not set".to_owned())
            })?;
            let username = std::env::var("USERNAME").map_err(|_| {
                SetupError::Io("USERNAME environment variable is not set".to_owned())
            })?;
            let domain = std::env::var("USERDOMAIN").unwrap_or_default();
            let user_id = if domain.trim().is_empty() {
                username
            } else {
                format!("{domain}\\{username}")
            };

            let local_base = PathBuf::from(local_app_data);
            (
                local_base.join("Programs").join("pacgate"),
                local_base.join("pacgate"),
                PathBuf::from(user_profile),
                user_id,
            )
        };

        #[cfg(not(windows))]
        let (default_install_dir, state_dir, user_profile_dir, task_user_id) = {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let user = std::env::var("USER").unwrap_or_else(|_| "user".to_owned());
            (
                home.join(".local").join("share").join("pacgate"),
                home.join(".local").join("state").join("pacgate"),
                home,
                user,
            )
        };

        let is_interactive = io::IsTerminal::is_terminal(&io::stdin());

        Ok(Self {
            current_exe,
            default_install_dir,
            state_dir,
            user_profile_dir,
            task_user_id,
            enforce_windows_paths: cfg!(windows),
            task_exe_path_override: None,
            is_interactive,
        })
    }

    #[must_use]
    pub fn manifest_path(&self) -> PathBuf {
        self.state_dir.join(INSTALL_MANIFEST_FILENAME)
    }

    #[must_use]
    pub fn wslconfig_path(&self) -> PathBuf {
        self.user_profile_dir.join(".wslconfig")
    }

    #[must_use]
    pub fn wslconfig_backup_path(&self) -> PathBuf {
        self.user_profile_dir.join(WSLCONFIG_BACKUP_FILENAME)
    }

    /// Derives a collision-free, per-user Windows Scheduled Task name (`pacgate-<user>-<hash16>`)
    /// so multiple Windows accounts on the same workstation never collide in Task Scheduler's
    /// machine-wide task namespace.
    #[must_use]
    pub fn task_name(&self) -> String {
        task_name_for_user(&self.task_user_id)
    }
}

/// Derives a deterministic, Task-Scheduler-safe, per-user task name from a Windows user ID
/// (e.g. `DOMAIN\alice` -> `pacgate-alice-<16-hex-fnv1a64>`).
///
/// Output contains only ASCII lowercase alphanumerics, `-`, and `_` (safe for `schtasks /TN`),
/// is case-insensitive with respect to `user_id`, and disambiguates users across domains or
/// punctuation-only username differences.
#[must_use]
pub fn task_name_for_user(user_id: &str) -> String {
    let norm = user_id.trim().to_ascii_lowercase();
    // 64-bit FNV-1a hash over normalized domain\user string.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in norm.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }

    let raw_user = norm.rsplit('\\').next().unwrap_or(&norm);
    let mut slug = String::with_capacity(24);
    for ch in raw_user.chars() {
        if slug.len() >= 24 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches(|c| c == '-' || c == '_');
    let slug = if slug.is_empty() { "user" } else { slug };
    format!("{DEFAULT_TASK_NAME}-{slug}-{hash:016x}")
}

/// Probe interface checking whether `pacgate` is accepting TCP connections on `127.0.0.1:<port>`
/// and whether a port is free to bind before mutating proxy settings.
pub trait LoopbackProbe {
    fn is_listening(&self, port: u16) -> bool;

    /// Returns `true` when `127.0.0.1:<port>` is free to bind (no unrelated listener present).
    fn is_port_available(&self, port: u16) -> bool {
        !self.is_listening(port)
    }
}

/// Real loopback TCP connect and bind-availability probe (`127.0.0.1:<port>`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TcpLoopbackProbe;

impl LoopbackProbe for TcpLoopbackProbe {
    fn is_listening(&self, port: u16) -> bool {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
    }

    fn is_port_available(&self, port: u16) -> bool {
        if self.is_listening(port) {
            return false;
        }
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        std::net::TcpListener::bind(addr).is_ok()
    }
}

/// Executes `pacgate install` end-to-end (or prints planned actions in `--dry-run`).
#[allow(clippy::too_many_arguments)]
pub fn run_install<E, T, Wsl, P, Pac, Dns, Auth, In, Out>(
    opts: &InstallCliOptions,
    resolved: &ResolvedPolicy,
    platform_name: &str,
    ctx: &SetupContext,
    env_store: &E,
    scheduler: &T,
    wsl: &Wsl,
    probe: &P,
    pac: &Pac,
    dns: Dns,
    auth: &Auth,
    input: &mut In,
    out: &mut Out,
) -> Result<ExitCode, SetupError>
where
    E: UserEnvStore,
    T: TaskScheduler,
    Wsl: WslController,
    P: LoopbackProbe,
    Pac: PacResolver,
    Dns: CnameResolver,
    Auth: KerberosAuth,
    In: BufRead,
    Out: Write,
{
    run_install_with_ui(
        opts,
        resolved,
        platform_name,
        ctx,
        env_store,
        scheduler,
        wsl,
        probe,
        pac,
        dns,
        auth,
        UiLang::detect(),
        wrapper_verified_from_env(),
        input,
        out,
    )
}

/// Executes `pacgate install` with explicit UI language and wrapper verification flag.
#[allow(clippy::too_many_arguments)]
pub fn run_install_with_ui<E, T, Wsl, P, Pac, Dns, Auth, In, Out>(
    opts: &InstallCliOptions,
    resolved: &ResolvedPolicy,
    platform_name: &str,
    ctx: &SetupContext,
    env_store: &E,
    scheduler: &T,
    wsl: &Wsl,
    probe: &P,
    pac: &Pac,
    dns: Dns,
    auth: &Auth,
    lang: UiLang,
    wrapper_verified: bool,
    input: &mut In,
    out: &mut Out,
) -> Result<ExitCode, SetupError>
where
    E: UserEnvStore,
    T: TaskScheduler,
    Wsl: WslController,
    P: LoopbackProbe,
    Pac: PacResolver,
    Dns: CnameResolver,
    Auth: KerberosAuth,
    In: BufRead,
    Out: Write,
{
    let port = resolved.config.port;
    let proxy_url = loopback_proxy_url(port);
    let (install_dir, target_exe) = resolve_target_paths(opts, ctx)?;

    let install_dir_str = path_to_utf8(&install_dir)?;
    let target_exe_str = path_to_utf8(&target_exe)?;
    let task_exe_str = ctx
        .task_exe_path_override
        .as_deref()
        .unwrap_or(target_exe_str);

    if ctx.enforce_windows_paths {
        validate_windows_install_dir(install_dir_str)?;
        validate_windows_exe_path(target_exe_str)?;
    }

    let existing_manifest = load_manifest_if_exists(&ctx.manifest_path())?;
    let user_agent_mode = opts
        .user_agent_mode
        .or_else(|| existing_manifest.as_ref().map(|m| m.user_agent_mode))
        .unwrap_or(resolved.config.user_agent_mode);

    // Validate Task XML early before making any host mutation.
    let task_name = ctx.task_name();
    let task_xml =
        render_scheduled_task_xml(&ctx.task_user_id, task_exe_str, port, user_agent_mode)?;

    let existing_task = scheduler.query_task(&task_name)?;

    // Snapshot current User env vars before any change.
    let cur_path_entry = env_store.get_var("Path")?;
    let cur_http_entry = env_store.get_var("HTTP_PROXY")?;
    let cur_https_entry = env_store.get_var("HTTPS_PROXY")?;
    let cur_no_proxy_entry = env_store.get_var("NO_PROXY")?;

    // Inspect WSL availability and planned changes.
    let wsl_available = !opts.no_wsl && wsl.is_available();
    if !opts.no_wsl && !wsl_available {
        if let WslDistroTarget::Named(ref wanted) = opts.wsl_distro {
            return Err(SetupError::WslFailure(format!(
                "cannot configure --wsl-distro '{wanted}': WSL2 is not available on this host"
            )));
        }
        if let Some(ref prev) = existing_manifest
            && !prev.configured_wsl_distros.is_empty()
            && (prev.port != port || prev.wsl_configured_port != Some(port))
        {
            return Err(SetupError::WslFailure(format!(
                "cannot migrate managed WSL distro(s) [{}] to port {port} while WSL2 is unavailable (retry once WSL2 is reachable, or pass '--no-wsl' if WSL2 was uninstalled)",
                prev.configured_wsl_distros.join(", ")
            )));
        }
    }
    let ipv6_disabled = if wsl_available {
        env_store.is_host_ipv6_disabled()?
    } else {
        false
    };
    let existing_wslconfig = if wsl_available {
        read_optional_file(&ctx.wslconfig_path())?
    } else {
        None
    };
    let wslconfig_merge = if wsl_available {
        Some(merge_wslconfig(
            existing_wslconfig.as_deref(),
            opts.wsl_networking_mode,
            ipv6_disabled,
        ))
    } else {
        None
    };
    let (installed_distros, target_distros) = if wsl_available {
        let installed = wsl.list_distros()?;
        let mut targets = select_target_wsl_distros(&installed, &opts.wsl_distro)?;
        // Migrate any still-installed previously managed WSL distros whenever the listener port
        // changed or a previous port migration did not finish updating that distro.
        if let Some(ref prev) = existing_manifest {
            for prev_distro in &prev.configured_wsl_distros {
                if let Some(found) = installed.iter().find(|d| {
                    d.name.eq_ignore_ascii_case(prev_distro)
                        && !pacgate_core::setup::env_block::is_internal_wsl_distro(&d.name)
                }) && !targets.iter().any(|t| t.eq_ignore_ascii_case(&found.name))
                {
                    let needs_migration = prev.port != port
                        || prev.wsl_configured_port != Some(port)
                        || !wsl.check_distro_proxy(&found.name, port).unwrap_or(false);
                    if needs_migration {
                        targets.push(found.name.clone());
                    }
                }
            }
        }
        (installed, targets)
    } else {
        (Vec::new(), Vec::new())
    };

    let same_exe = paths_refer_to_same_file(&ctx.current_exe, &target_exe);
    let will_copy_binary = !opts.in_place && !same_exe;

    if opts.dry_run {
        let _ = writeln!(
            out,
            "=== pacgate install --dry-run (no changes applied) ==="
        );
        let _ = writeln!(out, "  Listen endpoint: 127.0.0.1:{port}");
        let _ = writeln!(
            out,
            "  User-Agent mode: {}",
            match user_agent_mode {
                UserAgentMode::Forward => "forward".to_owned(),
                UserAgentMode::Curl => format!("curl ({DEFAULT_CURL_USER_AGENT})"),
            }
        );
        let locked = resolved.locked.locked_names();
        if !locked.is_empty() {
            let _ = writeln!(out, "  HKLM policy locks: {}", locked.join(", "));
        }
        if existing_task == TaskState::NotInstalled && !probe.is_port_available(port) {
            let _ = writeln!(
                out,
                "  [WARN] 127.0.0.1:{port} is already in use by another process; install will fail unless that process stops or --port <N> is changed"
            );
        }
        if will_copy_binary {
            let _ = writeln!(
                out,
                "  [PLAN] Copy binary: {} -> {target_exe_str}",
                ctx.current_exe.display()
            );
        } else {
            let _ = writeln!(out, "  [PLAN] Use binary in place: {target_exe_str}");
        }
        let _ = writeln!(
            out,
            "  [PLAN] Register and start logon Scheduled Task '{task_name}' (current state: {existing_task:?})"
        );
        if opts.no_path {
            let _ = writeln!(out, "  [PLAN] Skip User PATH update (--no-path)");
        } else {
            let (_, added) = merge_windows_path(
                cur_path_entry.as_ref().map(|e| e.value.as_str()),
                install_dir_str,
            );
            let _ = writeln!(
                out,
                "  [PLAN] User PATH: {}",
                if added {
                    format!("add '{install_dir_str}'")
                } else {
                    format!("already contains '{install_dir_str}'")
                }
            );
        }
        if opts.no_env {
            let _ = writeln!(out, "  [PLAN] Skip HKCU\\Environment proxy vars (--no-env)");
        } else {
            let merged_no = merge_no_proxy(cur_no_proxy_entry.as_ref().map(|e| e.value.as_str()));
            let _ = writeln!(
                out,
                "  [PLAN] HKCU\\Environment: HTTP_PROXY={proxy_url}, HTTPS_PROXY={proxy_url}, NO_PROXY={merged_no}"
            );
        }
        if opts.no_wsl {
            let _ = writeln!(out, "  [PLAN] Skip WSL2 configuration (--no-wsl)");
        } else if !wsl_available {
            let _ = writeln!(
                out,
                "  [PLAN] WSL2 not detected on this host; skipping .wslconfig and Linux distro setup"
            );
        } else {
            if let Some(ref merged) = wslconfig_merge {
                let _ = writeln!(
                    out,
                    "  [PLAN] .wslconfig ({}): networkingMode={}, dnsTunneling=true, autoProxy=false (host IPv6 disabled={ipv6_disabled}, changed={})",
                    ctx.wslconfig_path().display(),
                    merged
                        .effective_networking_mode
                        .as_deref()
                        .unwrap_or("keep"),
                    merged.changed
                );
            }
            if target_distros.is_empty() {
                let _ = writeln!(
                    out,
                    "  [PLAN] WSL2 distros: no user distributions found (internal runtimes skipped)"
                );
            } else {
                let _ = writeln!(
                    out,
                    "  [PLAN] WSL2 distros: configure /etc/environment, /etc/profile.d/99-pacgate.sh, /etc/apt/apt.conf.d/99pacgate, /etc/systemd/system.conf.d/99-pacgate.conf in [{}]",
                    target_distros.join(", ")
                );
            }
        }
        let _ = writeln!(
            out,
            "  [PLAN] Save install manifest: {}",
            ctx.manifest_path().display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    let is_upgrade = existing_manifest.is_some() || existing_task != TaskState::NotInstalled;
    let ver = env!("CARGO_PKG_VERSION");

    if opts.verbose {
        let _ = writeln!(out, "=== Installing pacgate {ver} (127.0.0.1:{port}) ===");
    } else {
        match (is_upgrade, lang) {
            (false, UiLang::En) => {
                let _ = writeln!(out, "Welcome to pacgate Setup (v{ver})");
                if wsl_available || opts.no_wsl {
                    let _ = writeln!(
                        out,
                        "This connects your apps and Linux tools to the company network."
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "This connects your apps to the company network automatically."
                    );
                }
                let _ = writeln!(
                    out,
                    "No admin rights or passwords are needed. You can undo this anytime."
                );
            }
            (false, UiLang::Fr) => {
                let _ = writeln!(
                    out,
                    "Bienvenue dans l'assistant d'installation de pacgate (v{ver})"
                );
                if wsl_available || opts.no_wsl {
                    let _ = writeln!(
                        out,
                        "Cet outil connecte vos applications et Linux (WSL) au réseau de l'organisation."
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "Cet outil connecte vos applications au réseau de l'organisation."
                    );
                }
                let _ = writeln!(
                    out,
                    "Aucun droit administrateur ni mot de passe n'est demandé."
                );
                let _ = writeln!(out, "Vous pouvez tout retirer à tout moment.");
            }
            (true, UiLang::En) => {
                let _ = writeln!(out, "Updating pacgate to v{ver}");
                let _ = writeln!(out, "Your existing settings are kept safely.");
            }
            (true, UiLang::Fr) => {
                let _ = writeln!(out, "Mise à jour de pacgate vers la version {ver}");
                let _ = writeln!(out, "Vos réglages existants sont conservés.");
            }
        }
    }

    // Initialize incremental recovery manifest from existing baseline (if upgrading) or fresh state,
    // and checkpoint it BEFORE every host mutation so any mid-install failure remains cleanly
    // reversible by `pacgate uninstall` and never corrupts the pre-pacgate baseline on retry.
    let mut working_manifest = existing_manifest.clone().unwrap_or(InstallManifest {
        schema: MANIFEST_SCHEMA_VERSION,
        installed_exe: target_exe_str.to_owned(),
        port,
        user_agent_mode,
        managed_proxy_ports: Vec::new(),
        path_added_dir: None,
        pending_path_added_dirs: Vec::new(),
        env_managed: false,
        orig_http_proxy: None,
        orig_http_proxy_kind: None,
        orig_https_proxy: None,
        orig_https_proxy_kind: None,
        orig_no_proxy: None,
        orig_no_proxy_kind: None,
        wslconfig_managed: false,
        wslconfig_snapshot: WslConfigSnapshot::default(),
        configured_wsl_distros: Vec::new(),
        wsl_configured_port: None,
    });
    let prev_port = existing_manifest.as_ref().map_or(port, |m| m.port);

    // 1. Stop existing task before checking port availability, swapping binary, or updating XML.
    if existing_task != TaskState::NotInstalled {
        if opts.verbose {
            let _ = writeln!(out, "[1/6] Stopping existing '{task_name}' task...");
        }
        let _ = scheduler.stop_task(&task_name);
        wait_for_port_stopped(probe, prev_port, Duration::from_secs(3));
    } else if opts.verbose {
        let _ = writeln!(out, "[1/6] No prior '{task_name}' task running.");
    }

    // Reject an occupied target port BEFORE modifying binaries, tasks, env vars, or WSL distros
    // so an unrelated listener can never be mistaken for a healthy pacgate daemon.
    if !probe.is_port_available(port) {
        if existing_task == TaskState::Running && prev_port != port {
            let _ = scheduler.start_task(&task_name);
        }
        return Err(SetupError::PortInUse(port));
    }

    if !opts.verbose {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{}",
            match lang {
                UiLang::En => "1. Getting ready",
                UiLang::Fr => "1. Préparation",
            }
        );
        let check_label = match (wrapper_verified, lang) {
            (true, UiLang::En) => "   Check installer file",
            (true, UiLang::Fr) => "   Vérifier le fichier d'installation",
            (false, UiLang::En) => "   Check system readiness",
            (false, UiLang::Fr) => "   Vérifier l'état du poste",
        };
        let _ = writeln!(out, "{}", dot_row(check_label, lang.done()));
        if existing_task != TaskState::NotInstalled {
            let pause_label = match lang {
                UiLang::En => "   Pause current version",
                UiLang::Fr => "   Mettre en pause la version actuelle",
            };
            let _ = writeln!(out, "{}", dot_row(pause_label, lang.done()));
        }
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{}",
            match (is_upgrade, lang) {
                (false, UiLang::En) => "2. Setting up pacgate on your account",
                (false, UiLang::Fr) => "2. Installation sur votre compte",
                (true, UiLang::En) => "2. Updating your account",
                (true, UiLang::Fr) => "2. Mise à jour sur votre compte",
            }
        );
    }

    // Track per-step mutations so `--rollback-on-failure` (used by MSI upgrades and CLI-to-MSI
    // migrations) can cleanly restore the prior task, User PATH, HKCU\Environment, .wslconfig,
    // WSL distros, and install-state.ini before Windows Installer rolls back the new binary.
    let mut task_mutated = false;
    let mut path_mutated = false;
    let mut env_vars_mutated = false;
    let mut wslconfig_mutated = false;
    let mut created_wslconfig_backup = false;
    let mut applied_wsl_distros: Vec<String> = Vec::new();
    let mut failed_wsl_distro: Option<String> = None;
    let mut env_port_drift: Option<u16> = None;
    let mut wsl_port_drift: Option<(u16, Vec<String>)> = None;

    let apply_result: Result<bool, SetupError> = (|| {
        // 2. Stage & atomically install binary (unless --in-place or already running from target).
        if will_copy_binary {
            if opts.verbose {
                let _ = writeln!(out, "[2/6] Installing binary to {target_exe_str}...");
            }
            install_binary_atomically(&ctx.current_exe, &install_dir, &target_exe)?;
        } else if opts.verbose {
            let _ = writeln!(out, "[2/6] Registering binary in place: {target_exe_str}");
        }
        working_manifest.installed_exe = target_exe_str.to_owned();
        persist_manifest(&ctx.manifest_path(), &working_manifest)?;
        if !opts.verbose {
            let label = match (is_upgrade, lang) {
                (false, UiLang::En) => "   Install pacgate for your user",
                (false, UiLang::Fr) => "   Installer pacgate dans votre espace",
                (true, UiLang::En) => "   Replace pacgate with the new version",
                (true, UiLang::Fr) => "   Remplacer pacgate par la nouvelle version",
            };
            let _ = writeln!(out, "{}", dot_row(label, lang.done()));
        }

        // 3. Register and start per-user headless Scheduled Task.
        if opts.verbose {
            let _ = writeln!(
                out,
                "[3/6] Registering and starting per-user headless logon task '{task_name}'..."
            );
        }
        task_mutated = true;
        scheduler.create_task_from_xml(&task_name, &task_xml)?;
        working_manifest.user_agent_mode = user_agent_mode;
        persist_manifest(&ctx.manifest_path(), &working_manifest)?;
        scheduler.start_task(&task_name)?;
        if !opts.verbose {
            let label = match (is_upgrade, lang) {
                (false, UiLang::En) => "   Start automatically when you sign in",
                (false, UiLang::Fr) => "   Activer le lancement au démarrage",
                (true, UiLang::En) => "   Restart automatic startup",
                (true, UiLang::Fr) => "   Relancer le démarrage automatique",
            };
            let _ = writeln!(out, "{}", dot_row(label, lang.done()));
        }

        // 4. Update HKCU\Environment (User PATH + HTTP_PROXY/HTTPS_PROXY/NO_PROXY) + broadcast.
        let mut env_changed = false;

        if !opts.no_path {
            let mut working_path_val = cur_path_entry
                .as_ref()
                .map(|e| e.value.clone())
                .unwrap_or_default();
            let path_kind = cur_path_entry
                .as_ref()
                .map_or(EnvValueKind::ExpandSz, |e| e.kind);

            // If upgrading to a different install directory (or recovering from an interrupted move),
            // remove stale pacgate PATH entries while retaining recovery metadata until the write lands.
            let mut stale_dirs: Vec<String> = Vec::new();
            if let Some(ref prev_dir) = working_manifest.path_added_dir
                && !prev_dir.eq_ignore_ascii_case(install_dir_str)
            {
                stale_dirs.push(prev_dir.clone());
            }
            for pending_dir in &working_manifest.pending_path_added_dirs {
                if !pending_dir.eq_ignore_ascii_case(install_dir_str)
                    && !stale_dirs
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(pending_dir))
                {
                    stale_dirs.push(pending_dir.clone());
                }
            }
            let moved_install_dir = !stale_dirs.is_empty();
            let mut removed_stale_path = false;
            for stale in &stale_dirs {
                let cleaned = remove_windows_path(&working_path_val, stale);
                if cleaned != working_path_val {
                    working_path_val = cleaned;
                    removed_stale_path = true;
                }
            }

            let (updated_path, added) = merge_windows_path(
                if working_path_val.is_empty() {
                    None
                } else {
                    Some(working_path_val.as_str())
                },
                install_dir_str,
            );
            if added || removed_stale_path {
                // Retain the old `path_added_dir` AND accumulate every in-flight destination in
                // `pending_path_added_dirs` BEFORE mutating `HKCU\Environment\Path`, so chained
                // interrupted migrations never lose track of a previously applied directory.
                if added
                    && !working_manifest
                        .pending_path_added_dirs
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(install_dir_str))
                {
                    working_manifest
                        .pending_path_added_dirs
                        .push(install_dir_str.to_owned());
                }
                persist_manifest(&ctx.manifest_path(), &working_manifest)?;
                path_mutated = true;
                env_store.set_var(
                    "Path",
                    &EnvEntry {
                        value: updated_path,
                        kind: path_kind,
                    },
                )?;
                // PATH write succeeded: commit the new managed directory and clear pending state.
                if added {
                    working_manifest.path_added_dir = Some(install_dir_str.to_owned());
                } else if moved_install_dir {
                    working_manifest.path_added_dir = None;
                }
                working_manifest.pending_path_added_dirs.clear();
                persist_manifest(&ctx.manifest_path(), &working_manifest)?;
                env_changed = true;
            }
        }

        if !opts.no_env {
            let was_env_managed = working_manifest.env_managed;
            if !was_env_managed {
                working_manifest.env_managed = true;
                working_manifest.orig_http_proxy = cur_http_entry.as_ref().map(|e| e.value.clone());
                working_manifest.orig_http_proxy_kind = cur_http_entry.as_ref().map(|e| e.kind);
                working_manifest.orig_https_proxy =
                    cur_https_entry.as_ref().map(|e| e.value.clone());
                working_manifest.orig_https_proxy_kind = cur_https_entry.as_ref().map(|e| e.kind);
                working_manifest.orig_no_proxy =
                    cur_no_proxy_entry.as_ref().map(|e| e.value.clone());
                working_manifest.orig_no_proxy_kind = cur_no_proxy_entry.as_ref().map(|e| e.kind);
            } else if !working_manifest
                .managed_proxy_ports
                .contains(&working_manifest.port)
            {
                // Retain the current manifest port alongside any previously pending ports before
                // starting another port migration, so chained interrupted retries still revert cleanly.
                working_manifest
                    .managed_proxy_ports
                    .push(working_manifest.port);
            }
            if !working_manifest.managed_proxy_ports.contains(&port) {
                working_manifest.managed_proxy_ports.push(port);
            }
            working_manifest.port = port;
            // Checkpoint original environment values, registry kinds, and all in-flight managed ports
            // BEFORE overwriting HKCU\Environment.
            persist_manifest(&ctx.manifest_path(), &working_manifest)?;

            let merged_no_proxy =
                merge_no_proxy(cur_no_proxy_entry.as_ref().map(|e| e.value.as_str()));
            let no_proxy_kind = cur_no_proxy_entry
                .as_ref()
                .map_or(EnvValueKind::Sz, |e| e.kind);
            env_vars_mutated = true;
            env_store.set_var(
                "HTTP_PROXY",
                &EnvEntry {
                    value: proxy_url.clone(),
                    kind: EnvValueKind::Sz,
                },
            )?;
            env_store.set_var(
                "HTTPS_PROXY",
                &EnvEntry {
                    value: proxy_url.clone(),
                    kind: EnvValueKind::Sz,
                },
            )?;
            env_store.set_var(
                "NO_PROXY",
                &EnvEntry {
                    value: merged_no_proxy,
                    kind: no_proxy_kind,
                },
            )?;
            // Every proxy variable now points to `port`; collapse recovery ports and checkpoint.
            working_manifest.managed_proxy_ports = vec![port];
            persist_manifest(&ctx.manifest_path(), &working_manifest)?;
            env_changed = true;
        } else if working_manifest.env_managed && working_manifest.port != port {
            if working_manifest.managed_proxy_ports.is_empty() {
                working_manifest
                    .managed_proxy_ports
                    .push(working_manifest.port);
            }
            env_port_drift = Some(working_manifest.port);
            if opts.verbose {
                let _ = writeln!(
                    out,
                    "[WARN] Port changed from {} to {port} with --no-env; HKCU\\Environment proxy variables still point to {}.",
                    working_manifest.port, working_manifest.port
                );
            }
        }

        if env_changed {
            env_store.broadcast_change()?;
            if opts.verbose {
                let _ = writeln!(
                    out,
                    "[4/6] Updated HKCU\\Environment and broadcast WM_SETTINGCHANGE."
                );
            }
        } else if opts.verbose {
            let _ = writeln!(out, "[4/6] HKCU\\Environment unchanged.");
        }
        if !opts.verbose {
            let label = match (is_upgrade, lang) {
                (false, UiLang::En) => "   Update your app network settings",
                (false, UiLang::Fr) => "   Mettre à jour les réglages réseau",
                (true, UiLang::En) => "   Keep network settings up to date",
                (true, UiLang::Fr) => "   Actualiser les réglages réseau",
            };
            let status = if env_port_drift.is_some() {
                lang.needs_attention()
            } else if opts.no_env && opts.no_path {
                lang.skipped()
            } else {
                lang.done()
            };
            let _ = writeln!(out, "{}", dot_row(label, status));
        }

        // 5. Configure .wslconfig and targeted WSL2 Linux distros (when WSL is present).
        let mut wsl_mutated = false;

        if opts.no_wsl {
            if prev_port != port && !working_manifest.configured_wsl_distros.is_empty() {
                wsl_port_drift = Some((prev_port, working_manifest.configured_wsl_distros.clone()));
            }
            if opts.verbose {
                if let Some((old_port, ref distros)) = wsl_port_drift {
                    let _ = writeln!(
                        out,
                        "[WARN] Port changed from {old_port} to {port} with --no-wsl; previously configured WSL distro(s) [{}] still point to {old_port}.",
                        distros.join(", ")
                    );
                }
                let _ = writeln!(out, "[5/6] Skipping WSL2 configuration (--no-wsl).");
            } else {
                let label = match (is_upgrade, lang) {
                    (false, UiLang::En) => "   Configure Linux (WSL)",
                    (false, UiLang::Fr) => "   Configurer Linux (WSL)",
                    (true, UiLang::En) => "   Refresh Linux (WSL)",
                    (true, UiLang::Fr) => "   Actualiser Linux (WSL)",
                };
                let status = if wsl_port_drift.is_some() {
                    lang.needs_attention()
                } else {
                    lang.skipped()
                };
                let _ = writeln!(out, "{}", dot_row(label, status));
            }
        } else if !wsl_available {
            if opts.verbose {
                let _ = writeln!(
                    out,
                    "[5/6] WSL2 not detected on this host; skipping .wslconfig and Linux distro setup."
                );
            } else {
                let label = match (is_upgrade, lang) {
                    (false, UiLang::En) => "   Configure Linux (WSL)",
                    (false, UiLang::Fr) => "   Configurer Linux (WSL)",
                    (true, UiLang::En) => "   Refresh Linux (WSL)",
                    (true, UiLang::Fr) => "   Actualiser Linux (WSL)",
                };
                let _ = writeln!(out, "{}", dot_row(label, lang.skipped_not_installed()));
            }
        } else {
            if let Some(merged) = wslconfig_merge {
                if !working_manifest.wslconfig_managed {
                    working_manifest.wslconfig_managed = true;
                    working_manifest.wslconfig_snapshot = merged.snapshot;
                } else if !working_manifest.wslconfig_snapshot.managed_networking_mode
                    && merged.snapshot.managed_networking_mode
                {
                    working_manifest.wslconfig_snapshot.managed_networking_mode = true;
                    working_manifest.wslconfig_snapshot.orig_networking_mode =
                        merged.snapshot.orig_networking_mode;
                }
                // Checkpoint .wslconfig baseline BEFORE writing to disk.
                persist_manifest(&ctx.manifest_path(), &working_manifest)?;

                if merged.changed {
                    if existing_wslconfig.is_some() && !ctx.wslconfig_backup_path().exists() {
                        fs::copy(ctx.wslconfig_path(), ctx.wslconfig_backup_path()).map_err(
                            |e| {
                                SetupError::Io(format!(
                                    "failed to create one-time .wslconfig backup: {e}"
                                ))
                            },
                        )?;
                        created_wslconfig_backup = true;
                    }
                    wslconfig_mutated = true;
                    write_file_atomically(&ctx.wslconfig_path(), &merged.content)?;
                    wsl_mutated = true;
                }
                if opts.verbose {
                    let _ = writeln!(
                        out,
                        "[5/6] .wslconfig ready (networkingMode={}, dnsTunneling=true, autoProxy=false).",
                        merged
                            .effective_networking_mode
                            .as_deref()
                            .unwrap_or("keep")
                    );
                }
            }

            // Prune distros that were uninstalled externally when migrating on a port change.
            if prev_port != port || working_manifest.wsl_configured_port != Some(port) {
                working_manifest.configured_wsl_distros.retain(|d| {
                    installed_distros
                        .iter()
                        .any(|inst| inst.name.eq_ignore_ascii_case(d))
                });
            }

            if target_distros.is_empty() {
                if opts.verbose {
                    let _ = writeln!(
                        out,
                        "      No user WSL distributions installed (internal runtimes skipped)."
                    );
                }
            } else {
                for distro in &target_distros {
                    if !working_manifest
                        .configured_wsl_distros
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(distro))
                    {
                        working_manifest.configured_wsl_distros.push(distro.clone());
                    }
                    // Checkpoint distro membership BEFORE mutating guest files so partial writes can
                    // always be reverted cleanly by `pacgate uninstall`.
                    persist_manifest(&ctx.manifest_path(), &working_manifest)?;
                    if let Err(err) = wsl.apply_distro_proxy(distro, port) {
                        failed_wsl_distro = Some(distro.clone());
                        return Err(err);
                    }
                    applied_wsl_distros.push(distro.clone());
                    wsl_mutated = true;
                    if opts.verbose {
                        let _ = writeln!(out, "      Configured WSL2 distro '{distro}'.");
                    }
                }
            }
            if !opts.verbose {
                let base = match (is_upgrade, lang) {
                    (false, UiLang::En) => "   Configure Linux",
                    (false, UiLang::Fr) => "   Configurer Linux",
                    (true, UiLang::En) => "   Refresh Linux",
                    (true, UiLang::Fr) => "   Actualiser Linux",
                };
                let label = format_wsl_label(lang, &target_distros, base);
                let _ = writeln!(out, "{}", dot_row(&label, lang.done()));
            }
            working_manifest.wsl_configured_port =
                if working_manifest.configured_wsl_distros.is_empty() {
                    None
                } else {
                    Some(port)
                };
        }

        // 6. Final manifest checkpoint confirming complete state.
        working_manifest.port = port;
        working_manifest.user_agent_mode = user_agent_mode;
        persist_manifest(&ctx.manifest_path(), &working_manifest)?;
        if opts.verbose {
            let _ = writeln!(
                out,
                "[6/6] Saved install manifest to {}.",
                ctx.manifest_path().display()
            );
        }
        Ok(wsl_mutated)
    })();

    let wsl_mutated = match apply_result {
        Ok(mutated) => mutated,
        Err(err) => {
            if opts.rollback_on_failure {
                let mut host_rollback_ok = true;
                if task_mutated {
                    let _ = scheduler.stop_task(&task_name);
                    wait_for_port_stopped(probe, port, Duration::from_secs(3));
                    if existing_task == TaskState::NotInstalled {
                        if scheduler.delete_task(&task_name).is_err() {
                            host_rollback_ok = false;
                        }
                    } else if let Some(ref prev) = existing_manifest {
                        let prev_task_exe =
                            if validate_windows_exe_path(&prev.installed_exe).is_ok() {
                                prev.installed_exe.as_str()
                            } else {
                                ctx.task_exe_path_override
                                    .as_deref()
                                    .unwrap_or(prev.installed_exe.as_str())
                            };
                        match render_scheduled_task_xml(
                            &ctx.task_user_id,
                            prev_task_exe,
                            prev.port,
                            prev.user_agent_mode,
                        ) {
                            Ok(prev_xml) => {
                                if scheduler
                                    .create_task_from_xml(&task_name, &prev_xml)
                                    .is_err()
                                {
                                    host_rollback_ok = false;
                                }
                            }
                            Err(_) => host_rollback_ok = false,
                        }
                    } else {
                        host_rollback_ok = false;
                    }
                }

                if path_mutated || env_vars_mutated {
                    if path_mutated
                        && restore_env_snapshot(env_store, "Path", cur_path_entry.as_ref()).is_err()
                    {
                        host_rollback_ok = false;
                    }
                    if env_vars_mutated {
                        if restore_env_snapshot(env_store, "HTTP_PROXY", cur_http_entry.as_ref())
                            .is_err()
                        {
                            host_rollback_ok = false;
                        }
                        if restore_env_snapshot(env_store, "HTTPS_PROXY", cur_https_entry.as_ref())
                            .is_err()
                        {
                            host_rollback_ok = false;
                        }
                        if restore_env_snapshot(env_store, "NO_PROXY", cur_no_proxy_entry.as_ref())
                            .is_err()
                        {
                            host_rollback_ok = false;
                        }
                    }
                    let _ = env_store.broadcast_change();
                }

                if wslconfig_mutated {
                    match existing_wslconfig {
                        Some(ref orig) => {
                            if write_file_atomically(&ctx.wslconfig_path(), orig).is_err() {
                                host_rollback_ok = false;
                            }
                        }
                        None => {
                            if let Err(e) = fs::remove_file(ctx.wslconfig_path())
                                && e.kind() != io::ErrorKind::NotFound
                            {
                                host_rollback_ok = false;
                            }
                        }
                    }
                    if created_wslconfig_backup {
                        let _ = fs::remove_file(ctx.wslconfig_backup_path());
                    }
                }

                let mut wsl_rollback_ok = true;
                let mut wsl_port_restore_failed = false;
                let mut unreverted_new_distros: Vec<String> = Vec::new();
                let mut failed_restore_distros: Vec<String> = Vec::new();
                let prev_wsl_port = existing_manifest
                    .as_ref()
                    .and_then(|p| p.wsl_configured_port.or(Some(p.port)));
                for distro in &applied_wsl_distros {
                    let was_configured = existing_manifest.as_ref().is_some_and(|p| {
                        p.configured_wsl_distros
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(distro))
                    });
                    if !was_configured {
                        if wsl.remove_distro_proxy(distro).is_err() {
                            wsl_rollback_ok = false;
                            if !unreverted_new_distros
                                .iter()
                                .any(|d| d.eq_ignore_ascii_case(distro))
                            {
                                unreverted_new_distros.push(distro.clone());
                            }
                        }
                    } else if let Some(old_port) = prev_wsl_port
                        && old_port != port
                        && wsl.apply_distro_proxy(distro, old_port).is_err()
                    {
                        wsl_rollback_ok = false;
                        wsl_port_restore_failed = true;
                        if !failed_restore_distros
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(distro))
                        {
                            failed_restore_distros.push(distro.clone());
                        }
                    }
                }
                if let Some(ref failed_distro) = failed_wsl_distro {
                    let was_configured = existing_manifest.as_ref().is_some_and(|p| {
                        p.configured_wsl_distros
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(failed_distro))
                    });
                    if !was_configured {
                        if wsl.remove_distro_proxy(failed_distro).is_err() {
                            wsl_rollback_ok = false;
                            if !unreverted_new_distros
                                .iter()
                                .any(|d| d.eq_ignore_ascii_case(failed_distro))
                            {
                                unreverted_new_distros.push(failed_distro.clone());
                            }
                        }
                    } else if let Some(old_port) = prev_wsl_port
                        && old_port != port
                    {
                        if wsl.apply_distro_proxy(failed_distro, old_port).is_err() {
                            wsl_rollback_ok = false;
                            wsl_port_restore_failed = true;
                            if !failed_restore_distros
                                .iter()
                                .any(|d| d.eq_ignore_ascii_case(failed_distro))
                            {
                                failed_restore_distros.push(failed_distro.clone());
                            }
                        }
                    } else {
                        // A same-port `apply_distro_proxy` failed mid-write; mark WSL sync
                        // pending so status warns and the next `pacgate install` reconciles it.
                        wsl_rollback_ok = false;
                        wsl_port_restore_failed = true;
                        if !failed_restore_distros
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(failed_distro))
                        {
                            failed_restore_distros.push(failed_distro.clone());
                        }
                    }
                }

                if let Some(ref prev) = existing_manifest {
                    let mut restored_manifest = prev.clone();
                    let had_unreverted_new = !unreverted_new_distros.is_empty();
                    for distro in &unreverted_new_distros {
                        if !restored_manifest
                            .configured_wsl_distros
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(distro))
                        {
                            restored_manifest
                                .configured_wsl_distros
                                .push(distro.clone());
                        }
                    }
                    if wsl_port_restore_failed || had_unreverted_new {
                        // Explicitly clear `wsl_configured_port` so `pacgate status` reports
                        // pending WSL port reconciliation and the next `pacgate install` (even on
                        // the restored port) re-converges every managed distro.
                        restored_manifest.wsl_configured_port = None;
                    }
                    // Restore install-state.ini whenever task, PATH, env, and .wslconfig rolled
                    // back cleanly (retaining any pending WSL migration state in the manifest).
                    if host_rollback_ok {
                        let _ = persist_manifest(&ctx.manifest_path(), &restored_manifest);
                    }

                    // When migrating from a different executable path (e.g., custom CLI dir ->
                    // MSI), the prior binary remains intact on disk outside MSI's file rollback
                    // target, so restart its task right here. When upgrading in place on the same
                    // path, leave it stopped until MSI finishes restoring the old binary
                    // (RollbackRestartPacgate).
                    let prev_exe_path = PathBuf::from(&prev.installed_exe);
                    let same_as_prev = paths_refer_to_same_file(&prev_exe_path, &target_exe);
                    if existing_task == TaskState::Running && !(opts.in_place && same_as_prev) {
                        let _ = scheduler.start_task(&task_name);
                    }
                } else if host_rollback_ok {
                    if unreverted_new_distros.is_empty() {
                        let _ = fs::remove_file(ctx.manifest_path());
                    } else {
                        let residual_manifest = InstallManifest {
                            schema: MANIFEST_SCHEMA_VERSION,
                            installed_exe: target_exe_str.to_owned(),
                            port,
                            user_agent_mode: UserAgentMode::Forward,
                            managed_proxy_ports: Vec::new(),
                            path_added_dir: None,
                            pending_path_added_dirs: Vec::new(),
                            env_managed: false,
                            orig_http_proxy: None,
                            orig_http_proxy_kind: None,
                            orig_https_proxy: None,
                            orig_https_proxy_kind: None,
                            orig_no_proxy: None,
                            orig_no_proxy_kind: None,
                            wslconfig_managed: false,
                            wslconfig_snapshot: WslConfigSnapshot::default(),
                            configured_wsl_distros: unreverted_new_distros.clone(),
                            wsl_configured_port: None,
                        };
                        let _ = persist_manifest(&ctx.manifest_path(), &residual_manifest);
                    }
                }

                let rollback_complete = host_rollback_ok && wsl_rollback_ok;
                if opts.verbose {
                    let _ = writeln!(
                        out,
                        "[ROLLBACK] Install failed ({err}); restored prior host state (complete={rollback_complete}, host_ok={host_rollback_ok}, wsl_ok={wsl_rollback_ok})."
                    );
                    if !failed_restore_distros.is_empty() {
                        let _ = writeln!(
                            out,
                            "[WARN] WSL2 distro(s) [{}] could not be restored to the prior port; retained pending WSL recovery state in manifest (run 'pacgate install' once WSL is reachable).",
                            failed_restore_distros.join(", ")
                        );
                    }
                    if !unreverted_new_distros.is_empty() {
                        let _ = writeln!(
                            out,
                            "[WARN] Newly touched WSL2 distro(s) [{}] could not be cleaned during rollback; retained in manifest for 'pacgate uninstall' or retry.",
                            unreverted_new_distros.join(", ")
                        );
                    }
                } else if rollback_complete {
                    let _ = writeln!(
                        out,
                        "{}",
                        match lang {
                            UiLang::En => "Restored your previous settings.",
                            UiLang::Fr => "Vos réglages précédents ont été rétablis.",
                        }
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "{}",
                        match lang {
                            UiLang::En =>
                                "Restored most settings. Saved recovery info was kept for Linux (WSL).",
                            UiLang::Fr =>
                                "La plupart des réglages ont été rétablis. Une sauvegarde WSL est conservée.",
                        }
                    );
                }
            }
            return Err(err);
        }
    };

    // Optional WSL restart handling.
    let mut wsl_restart_deferred = false;
    if wsl_mutated {
        let restarted = handle_wsl_restart(
            opts.restart_wsl,
            opts.no_restart_wsl,
            opts.yes,
            ctx.is_interactive,
            opts.verbose,
            lang,
            &target_distros,
            wsl,
            input,
            out,
        )?;
        wsl_restart_deferred = !restarted;
    }

    // Verify local listener health and optionally run condensed diagnostics.
    let listening = wait_for_port_listening(probe, port, Duration::from_secs(5));
    if opts.verbose {
        if listening {
            let _ = writeln!(out, "\n[OK] pacgate is listening on 127.0.0.1:{port}");
        } else {
            let _ = writeln!(
                out,
                "\n[WARN] pacgate task started, but 127.0.0.1:{port} did not accept connections within 5s. Run 'pacgate status' to inspect."
            );
        }

        if !opts.skip_diagnose {
            let _ = writeln!(out);
            let urls: Vec<String> = DEFAULT_DIAGNOSE_URLS
                .iter()
                .map(|u| (*u).to_owned())
                .collect();
            let _diag_code =
                diagnose::run_diagnose(&urls, platform_name, resolved, pac, dns, auth, out);
        }

        let _ = writeln!(
            out,
            "\nInstall complete. Open a new terminal or restart desktop apps to pick up User environment variables."
        );
        return Ok(ExitCode::SUCCESS);
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        match lang {
            UiLang::En => "3. Checking everything works",
            UiLang::Fr => "3. Vérification",
        }
    );

    if !listening {
        let label = match lang {
            UiLang::En => "   Start pacgate locally",
            UiLang::Fr => "   Démarrer pacgate sur votre poste",
        };
        let _ = writeln!(out, "{}", dot_row(label, lang.needs_attention()));
        let _ = writeln!(out);
        match lang {
            UiLang::En => {
                let _ = writeln!(
                    out,
                    "pacgate is installed, but did not finish starting yet."
                );
                let _ = writeln!(out, "Wait a moment and run: pacgate status");
            }
            UiLang::Fr => {
                let _ = writeln!(
                    out,
                    "pacgate est installé, mais ne répond pas encore sur votre poste."
                );
                let _ = writeln!(out, "Patientez un instant puis lancez : pacgate status");
            }
        }
        write_port_drift_warnings(out, lang, port, env_port_drift, wsl_port_drift.as_ref());
        write_pending_restart_and_reopen_hint(out, lang, wsl_restart_deferred);
        return Ok(ExitCode::SUCCESS);
    }

    let diag_ok = if opts.skip_diagnose {
        let label = match lang {
            UiLang::En => "   Start pacgate locally",
            UiLang::Fr => "   Démarrer pacgate sur votre poste",
        };
        let _ = writeln!(out, "{}", dot_row(label, lang.done()));
        true
    } else {
        let urls: Vec<String> = DEFAULT_DIAGNOSE_URLS
            .iter()
            .map(|u| (*u).to_owned())
            .collect();
        let code = diagnose::run_diagnose(
            &urls,
            platform_name,
            resolved,
            pac,
            dns,
            auth,
            &mut io::sink(),
        );
        let ok = code == ExitCode::SUCCESS;
        if ok {
            let label = match lang {
                UiLang::En => "   Test company network connection",
                UiLang::Fr => "   Tester l'accès au réseau de l'organisation",
            };
            let _ = writeln!(out, "{}", dot_row(label, lang.done()));
        } else {
            let start_label = match lang {
                UiLang::En => "   Start pacgate locally",
                UiLang::Fr => "   Démarrer pacgate sur votre poste",
            };
            let test_label = match lang {
                UiLang::En => "   Test company network connection",
                UiLang::Fr => "   Tester l'accès au réseau de l'organisation",
            };
            let _ = writeln!(out, "{}", dot_row(start_label, lang.done()));
            let _ = writeln!(out, "{}", dot_row(test_label, lang.needs_attention()));
        }
        ok
    };

    let _ = writeln!(out);
    if !diag_ok {
        match lang {
            UiLang::En => {
                let _ = writeln!(out, "pacgate is installed and safe to leave running.");
                let _ = writeln!(
                    out,
                    "We could not reach the company network yet. You may be off VPN."
                );
                let _ = writeln!(out);
                let _ = writeln!(out, "Next steps:");
                let _ = writeln!(out, "  1. Connect to your VPN or office network.");
                let _ = writeln!(
                    out,
                    "  2. Run 'pacgate --diagnose' to test the connection again."
                );
                let _ = writeln!(out, "  3. If it still fails, share that output with IT.");
            }
            UiLang::Fr => {
                let _ = writeln!(out, "pacgate est installé. Vous pouvez le laisser actif.");
                let _ = writeln!(
                    out,
                    "Le réseau de l'organisation ne répond pas encore (VPN déconnecté ?)."
                );
                let _ = writeln!(out);
                let _ = writeln!(out, "Étapes suivantes :");
                let _ = writeln!(out, "  1. Connectez-vous au VPN ou au réseau du bureau.");
                let _ = writeln!(
                    out,
                    "  2. Lancez 'pacgate --diagnose' pour retester la connexion."
                );
                let _ = writeln!(
                    out,
                    "  3. Si le problème persiste, envoyez ce résultat au support."
                );
            }
        }
        write_port_drift_warnings(out, lang, port, env_port_drift, wsl_port_drift.as_ref());
        write_pending_restart_and_reopen_hint(out, lang, wsl_restart_deferred);
        return Ok(ExitCode::SUCCESS);
    }

    if env_port_drift.is_some() || wsl_port_drift.is_some() {
        let _ = writeln!(
            out,
            "{}",
            match lang {
                UiLang::En => "pacgate is updated, but some settings still use the previous port.",
                UiLang::Fr =>
                    "pacgate est mis à jour, mais certains réglages utilisent encore l'ancien port.",
            }
        );
        write_port_drift_warnings(out, lang, port, env_port_drift, wsl_port_drift.as_ref());
        write_pending_restart_and_reopen_hint(out, lang, wsl_restart_deferred);
        return Ok(ExitCode::SUCCESS);
    }

    match (is_upgrade, wsl_restart_deferred, lang) {
        (true, true, UiLang::En) => {
            let _ = writeln!(out, "All set. pacgate is updated to v{ver}.");
            let _ = writeln!(
                out,
                "Remember to restart WSL when you are ready, then reopen your apps."
            );
        }
        (true, false, UiLang::En) => {
            let _ = writeln!(out, "All set. pacgate is updated to v{ver}.");
            let _ = writeln!(out, "Close and reopen your apps and terminals to finish.");
        }
        (false, true, UiLang::En) => {
            let _ = writeln!(
                out,
                "All set. Close and reopen your apps and terminals to finish."
            );
            let _ = writeln!(out, "Remember to restart WSL when you are ready.");
        }
        (false, false, UiLang::En) => {
            let _ = writeln!(
                out,
                "All set. Close and reopen your apps and terminals to finish."
            );
            let _ = writeln!(out, "Check status later: pacgate status");
            let _ = writeln!(out, "Remove anytime:     pacgate uninstall");
        }
        (true, true, UiLang::Fr) => {
            let _ = writeln!(out, "Tout est prêt. pacgate est à jour (version {ver}).");
            let _ = writeln!(
                out,
                "Pensez à redémarrer WSL plus tard, puis rouvrez vos applications."
            );
        }
        (true, false, UiLang::Fr) => {
            let _ = writeln!(out, "Tout est prêt. pacgate est à jour (version {ver}).");
            let _ = writeln!(out, "Fermez puis rouvrez vos applications et terminaux.");
        }
        (false, true, UiLang::Fr) => {
            let _ = writeln!(
                out,
                "Tout est prêt. Fermez puis rouvrez vos applications et terminaux."
            );
            let _ = writeln!(out, "Pensez à redémarrer WSL plus tard.");
        }
        (false, false, UiLang::Fr) => {
            let _ = writeln!(
                out,
                "Tout est prêt. Fermez puis rouvrez vos applications et terminaux."
            );
            let _ = writeln!(out, "Vérifier l'état : pacgate status");
            let _ = writeln!(out, "Tout retirer    : pacgate uninstall");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn write_port_drift_warnings<Out: Write>(
    out: &mut Out,
    lang: UiLang,
    new_port: u16,
    env_port_drift: Option<u16>,
    wsl_port_drift: Option<&(u16, Vec<String>)>,
) {
    if let Some(old_port) = env_port_drift {
        let _ = writeln!(out);
        match lang {
            UiLang::En => {
                let _ = writeln!(
                    out,
                    "Note: Your app network settings still use port {old_port} (--no-env was used)."
                );
                let _ = writeln!(
                    out,
                    "      Run 'pacgate install --port {new_port}' without --no-env to update them."
                );
            }
            UiLang::Fr => {
                let _ = writeln!(
                    out,
                    "Note : vos réglages réseau utilisent encore le port {old_port} (--no-env)."
                );
                let _ = writeln!(
                    out,
                    "       Relancez 'pacgate install --port {new_port}' sans --no-env pour les mettre à jour."
                );
            }
        }
    }
    if let Some((old_port, distros)) = wsl_port_drift {
        let _ = writeln!(out);
        let label = format_wsl_label(lang, distros, "Linux");
        match lang {
            UiLang::En => {
                let _ = writeln!(
                    out,
                    "Note: {label} still uses port {old_port} (--no-wsl was used)."
                );
                let _ = writeln!(
                    out,
                    "      Run 'pacgate install --port {new_port}' without --no-wsl to update it."
                );
            }
            UiLang::Fr => {
                let _ = writeln!(
                    out,
                    "Note : {label} utilise encore le port {old_port} (--no-wsl)."
                );
                let _ = writeln!(
                    out,
                    "       Relancez 'pacgate install --port {new_port}' sans --no-wsl pour le mettre à jour."
                );
            }
        }
    }
}

fn write_pending_restart_and_reopen_hint<Out: Write>(
    out: &mut Out,
    lang: UiLang,
    wsl_restart_deferred: bool,
) {
    let _ = writeln!(out);
    match (wsl_restart_deferred, lang) {
        (true, UiLang::En) => {
            let _ = writeln!(
                out,
                "Remember to restart WSL when you are ready, then reopen your apps and terminals."
            );
        }
        (false, UiLang::En) => {
            let _ = writeln!(out, "Close and reopen your apps and terminals to finish.");
        }
        (true, UiLang::Fr) => {
            let _ = writeln!(
                out,
                "Pensez à redémarrer WSL plus tard, puis rouvrez vos applications et terminaux."
            );
        }
        (false, UiLang::Fr) => {
            let _ = writeln!(out, "Fermez puis rouvrez vos applications et terminaux.");
        }
    }
}

/// Executes `pacgate install --start-only`: starts an already-registered per-user Scheduled Task
/// when it is currently stopped (`TaskState::Ready`) without mutating binaries, environment
/// variables, manifests, or WSL configuration.
///
/// Dispatched independently of HKLM runtime policy validation so MSI upgrade rollbacks can
/// restore a previously stopped task cleanly even if an invalid GPO policy aborted the upgrade.
pub fn run_start_only<T, P, Out>(
    dry_run: bool,
    fallback_port: u16,
    ctx: &SetupContext,
    scheduler: &T,
    probe: &P,
    out: &mut Out,
) -> Result<ExitCode, SetupError>
where
    T: TaskScheduler,
    P: LoopbackProbe,
    Out: Write,
{
    let task_name = ctx.task_name();
    let existing_manifest = load_manifest_if_exists(&ctx.manifest_path()).ok().flatten();
    let port = existing_manifest.as_ref().map_or(fallback_port, |m| m.port);

    if dry_run {
        let _ = writeln!(
            out,
            "[PLAN] Start existing Scheduled Task '{task_name}' if registered and stopped (port {port})"
        );
        return Ok(ExitCode::SUCCESS);
    }

    match scheduler.query_task(&task_name)? {
        TaskState::Ready => {
            scheduler.start_task(&task_name)?;
            let _ = wait_for_port_listening(probe, port, Duration::from_secs(3));
            let _ = writeln!(out, "Started '{task_name}'.");
        }
        TaskState::Running => {
            let _ = writeln!(out, "Task '{task_name}' is already running.");
        }
        TaskState::Disabled => {
            let _ = writeln!(out, "Task '{task_name}' is disabled; not starting.");
        }
        TaskState::NotInstalled => {
            let _ = writeln!(
                out,
                "Task '{task_name}' is not registered; nothing to start."
            );
        }
        TaskState::Unknown(state) => {
            let _ = writeln!(
                out,
                "Task '{task_name}' is in state '{state}'; skipping start."
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Executes `pacgate uninstall` (reversibly restoring pre-pacgate state from `install-state.ini`).
///
/// Independent of runtime `HKLM\SOFTWARE\Policies\pacgate` validation so invalid runtime policy
/// never prevents reverting user proxy variables or stopping the scheduled task.
#[allow(clippy::too_many_arguments)]
pub fn run_uninstall<E, T, Wsl, P, In, Out>(
    opts: &UninstallCliOptions,
    fallback_port: u16,
    ctx: &SetupContext,
    env_store: &E,
    scheduler: &T,
    wsl: &Wsl,
    probe: &P,
    input: &mut In,
    out: &mut Out,
) -> Result<ExitCode, SetupError>
where
    E: UserEnvStore,
    T: TaskScheduler,
    Wsl: WslController,
    P: LoopbackProbe,
    In: BufRead,
    Out: Write,
{
    run_uninstall_with_ui(
        opts,
        fallback_port,
        ctx,
        env_store,
        scheduler,
        wsl,
        probe,
        UiLang::detect(),
        wrapper_verified_from_env(),
        input,
        out,
    )
}

/// Executes `pacgate uninstall` with explicit UI language and wrapper verification flag.
#[allow(clippy::too_many_arguments)]
pub fn run_uninstall_with_ui<E, T, Wsl, P, In, Out>(
    opts: &UninstallCliOptions,
    fallback_port: u16,
    ctx: &SetupContext,
    env_store: &E,
    scheduler: &T,
    wsl: &Wsl,
    probe: &P,
    lang: UiLang,
    wrapper_verified: bool,
    input: &mut In,
    out: &mut Out,
) -> Result<ExitCode, SetupError>
where
    E: UserEnvStore,
    T: TaskScheduler,
    Wsl: WslController,
    P: LoopbackProbe,
    In: BufRead,
    Out: Write,
{
    let task_name = ctx.task_name();
    let existing_manifest = load_manifest_if_exists(&ctx.manifest_path())?;
    let port = existing_manifest.as_ref().map_or(fallback_port, |m| m.port);

    if opts.stop_only {
        if opts.dry_run {
            let _ = writeln!(
                out,
                "[PLAN] Stop Scheduled Task '{task_name}' and wait for 127.0.0.1:{port} to close"
            );
            return Ok(ExitCode::SUCCESS);
        }
        let state = scheduler.query_task(&task_name)?;
        if state != TaskState::NotInstalled {
            let _ = scheduler.stop_task(&task_name);
            wait_for_port_stopped(probe, port, Duration::from_secs(3));
        }
        let _ = writeln!(out, "Stopped '{task_name}' (if running).");
        return Ok(ExitCode::SUCCESS);
    }

    if opts.dry_run {
        let _ = writeln!(
            out,
            "=== pacgate uninstall --dry-run (no changes applied) ==="
        );
        let _ = writeln!(out, "  [PLAN] Stop and delete Scheduled Task '{task_name}'");
        if let Some(ref manifest) = existing_manifest {
            if manifest.env_managed {
                let _ = writeln!(
                    out,
                    "  [PLAN] Revert HKCU\\Environment HTTP_PROXY, HTTPS_PROXY, NO_PROXY to pre-pacgate values"
                );
            }
            if let Some(ref dir) = manifest.path_added_dir {
                let _ = writeln!(out, "  [PLAN] Remove '{dir}' from Windows User PATH");
            }
            for dir in &manifest.pending_path_added_dirs {
                let _ = writeln!(
                    out,
                    "  [PLAN] Remove pending '{dir}' from Windows User PATH"
                );
            }
            if !opts.no_wsl {
                if manifest.wslconfig_managed {
                    let _ = writeln!(
                        out,
                        "  [PLAN] Revert managed [wsl2] keys in {}",
                        ctx.wslconfig_path().display()
                    );
                }
                if !manifest.configured_wsl_distros.is_empty() {
                    let _ = writeln!(
                        out,
                        "  [PLAN] Remove pacgate proxy blocks/drop-ins from WSL distros: [{}]",
                        manifest.configured_wsl_distros.join(", ")
                    );
                }
            }
            let _ = writeln!(
                out,
                "  [PLAN] Delete install manifest: {}",
                ctx.manifest_path().display()
            );
            if !opts.keep_binary {
                let _ = writeln!(out, "  [PLAN] Remove binary: {}", manifest.installed_exe);
            } else {
                let _ = writeln!(out, "  [PLAN] Keep binary on disk (--keep-binary)");
            }
        } else {
            let _ = writeln!(
                out,
                "  [PLAN] No install manifest found at {}; only task cleanup would run",
                ctx.manifest_path().display()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    let task_state = scheduler.query_task(&task_name)?;

    if opts.verbose {
        let _ = writeln!(out, "=== Uninstalling pacgate ===");
        if task_state != TaskState::NotInstalled {
            let _ = scheduler.stop_task(&task_name);
            wait_for_port_stopped(probe, port, Duration::from_secs(3));
            scheduler.delete_task(&task_name)?;
            let _ = writeln!(out, "[1/5] Stopped and removed task '{task_name}'.");
        } else {
            let _ = writeln!(out, "[1/5] Task '{task_name}' is not registered.");
        }
    } else {
        let _ = writeln!(
            out,
            "{}",
            match lang {
                UiLang::En => "Removing pacgate from your account",
                UiLang::Fr => "Désinstallation de pacgate de votre compte",
            }
        );
        if existing_manifest.is_none() && task_state == TaskState::NotInstalled {
            let _ = writeln!(out);
            match lang {
                UiLang::En => {
                    let _ = writeln!(out, "pacgate is not currently installed on your account.");
                    let _ = writeln!(out, "Nothing needed to be removed.");
                }
                UiLang::Fr => {
                    let _ = writeln!(out, "pacgate n'est pas installé sur votre compte.");
                    let _ = writeln!(out, "Aucune suppression n'est nécessaire.");
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
        let _ = writeln!(
            out,
            "{}",
            match lang {
                UiLang::En => "Your previous network settings will be restored.",
                UiLang::Fr => "Vos réglages réseau d'origine vont être rétablis.",
            }
        );
        let _ = writeln!(out);
        if wrapper_verified {
            let _ = writeln!(
                out,
                "{}",
                match lang {
                    UiLang::En => "1. Getting ready",
                    UiLang::Fr => "1. Préparation",
                }
            );
            let check_label = match lang {
                UiLang::En => "   Check installer file",
                UiLang::Fr => "   Vérifier le fichier de désinstallation",
            };
            let _ = writeln!(out, "{}", dot_row(check_label, lang.done()));
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{}",
                match lang {
                    UiLang::En => "2. Removing pacgate",
                    UiLang::Fr => "2. Suppression",
                }
            );
        } else {
            let _ = writeln!(
                out,
                "{}",
                match lang {
                    UiLang::En => "1. Removing pacgate",
                    UiLang::Fr => "1. Suppression",
                }
            );
        }

        if task_state != TaskState::NotInstalled {
            let _ = scheduler.stop_task(&task_name);
            wait_for_port_stopped(probe, port, Duration::from_secs(3));
            scheduler.delete_task(&task_name)?;
        }
        let stop_label = match lang {
            UiLang::En => "   Stop automatic startup",
            UiLang::Fr => "   Arrêter le lancement au démarrage",
        };
        let _ = writeln!(out, "{}", dot_row(stop_label, lang.done()));
    }

    let Some(manifest) = existing_manifest else {
        if opts.verbose {
            let _ = writeln!(
                out,
                "No install manifest found at {}; nothing further to revert.",
                ctx.manifest_path().display()
            );
        } else {
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{}",
                match lang {
                    UiLang::En => "pacgate has been removed.",
                    UiLang::Fr => "pacgate est désinstallé.",
                }
            );
        }
        return Ok(ExitCode::SUCCESS);
    };

    // 2. Revert HKCU\Environment and User PATH (restoring original registry value kinds).
    let mut env_changed = false;
    let managed_proxy_urls: Vec<String> = if manifest.managed_proxy_ports.is_empty() {
        vec![loopback_proxy_url(manifest.port)]
    } else {
        manifest
            .managed_proxy_ports
            .iter()
            .map(|&p| loopback_proxy_url(p))
            .collect()
    };

    if manifest.env_managed {
        if revert_single_proxy_var(
            env_store,
            "HTTP_PROXY",
            &managed_proxy_urls,
            manifest.orig_http_proxy.as_deref(),
            manifest.orig_http_proxy_kind,
        )? {
            env_changed = true;
        }
        if revert_single_proxy_var(
            env_store,
            "HTTPS_PROXY",
            &managed_proxy_urls,
            manifest.orig_https_proxy.as_deref(),
            manifest.orig_https_proxy_kind,
        )? {
            env_changed = true;
        }
        if let Some(cur_no) = env_store.get_var("NO_PROXY")? {
            let target_kind = manifest.orig_no_proxy_kind.unwrap_or(cur_no.kind);
            match revert_no_proxy(&cur_no.value, manifest.orig_no_proxy.as_deref()) {
                Some(reverted) if reverted != cur_no.value || target_kind != cur_no.kind => {
                    env_store.set_var(
                        "NO_PROXY",
                        &EnvEntry {
                            value: reverted,
                            kind: target_kind,
                        },
                    )?;
                    env_changed = true;
                }
                Some(_) => {}
                None => {
                    env_store.delete_var("NO_PROXY")?;
                    env_changed = true;
                }
            }
        }
    }

    let mut path_dirs_to_remove: Vec<&str> = Vec::new();
    if let Some(ref dir) = manifest.path_added_dir {
        path_dirs_to_remove.push(dir.as_str());
    }
    for dir in &manifest.pending_path_added_dirs {
        if !path_dirs_to_remove
            .iter()
            .any(|d| d.eq_ignore_ascii_case(dir))
        {
            path_dirs_to_remove.push(dir.as_str());
        }
    }
    if !path_dirs_to_remove.is_empty()
        && let Some(cur_path) = env_store.get_var("Path")?
    {
        let mut updated = cur_path.value.clone();
        for dir in path_dirs_to_remove {
            updated = remove_windows_path(&updated, dir);
        }
        if updated != cur_path.value {
            if updated.is_empty() {
                env_store.delete_var("Path")?;
            } else {
                env_store.set_var(
                    "Path",
                    &EnvEntry {
                        value: updated,
                        kind: cur_path.kind,
                    },
                )?;
            }
            env_changed = true;
        }
    }

    if env_changed {
        env_store.broadcast_change()?;
        if opts.verbose {
            let _ = writeln!(
                out,
                "[2/5] Reverted HKCU\\Environment and broadcast WM_SETTINGCHANGE."
            );
        }
    } else if opts.verbose {
        let _ = writeln!(out, "[2/5] HKCU\\Environment already clean.");
    }
    if !opts.verbose {
        let restore_label = match lang {
            UiLang::En => "   Restore your app network settings",
            UiLang::Fr => "   Rétablir vos réglages réseau",
        };
        let _ = writeln!(out, "{}", dot_row(restore_label, lang.done()));
    }

    // 3. Revert .wslconfig and configured WSL2 distros.
    let mut wsl_mutated = false;
    let mut failed_wsl_distros: Vec<String> = Vec::new();
    if opts.no_wsl {
        if opts.verbose {
            let _ = writeln!(out, "[3/5] Skipping WSL2 revert (--no-wsl).");
        } else if !manifest.configured_wsl_distros.is_empty() {
            let label = format_wsl_label(
                lang,
                &manifest.configured_wsl_distros,
                match lang {
                    UiLang::En => "   Remove settings from Linux",
                    UiLang::Fr => "   Nettoyer Linux",
                },
            );
            let _ = writeln!(out, "{}", dot_row(&label, lang.skipped()));
        }
    } else {
        if manifest.wslconfig_managed
            && let Some(current_wsl) = read_optional_file(&ctx.wslconfig_path())?
        {
            match revert_wslconfig(&current_wsl, &manifest.wslconfig_snapshot) {
                Some(reverted) => {
                    if reverted != current_wsl {
                        write_file_atomically(&ctx.wslconfig_path(), &reverted)?;
                        wsl_mutated = true;
                    }
                }
                None => {
                    let _ = fs::remove_file(ctx.wslconfig_path());
                    wsl_mutated = true;
                }
            }
        }
        if !manifest.configured_wsl_distros.is_empty() {
            if wsl.is_available() {
                let installed_distros = wsl.list_distros().ok();
                for distro in &manifest.configured_wsl_distros {
                    // Skip distros that were already unregistered/deleted by the user.
                    if let Some(ref list) = installed_distros
                        && !list.iter().any(|d| d.name.eq_ignore_ascii_case(distro))
                    {
                        if opts.verbose {
                            let _ = writeln!(
                                out,
                                "      WSL distro '{distro}' is no longer installed; skipping."
                            );
                        }
                        continue;
                    }
                    match wsl.remove_distro_proxy(distro) {
                        Ok(()) => {
                            wsl_mutated = true;
                            if opts.verbose {
                                let _ = writeln!(
                                    out,
                                    "      Removed pacgate proxy config from '{distro}'."
                                );
                            }
                        }
                        Err(err) => {
                            failed_wsl_distros.push(distro.clone());
                            if opts.verbose {
                                let _ = writeln!(
                                    out,
                                    "      [WARN] Could not clean WSL distro '{distro}' ({err}); retaining in recovery manifest."
                                );
                            }
                        }
                    }
                }
            } else {
                // WSL is unavailable while previously configured distros remain recorded:
                // treat them as incomplete cleanup so recovery metadata is preserved until WSL
                // returns (or the user passes `--no-wsl` if WSL was permanently uninstalled).
                failed_wsl_distros.extend(manifest.configured_wsl_distros.iter().cloned());
                if opts.verbose {
                    let _ = writeln!(
                        out,
                        "      [WARN] WSL2 is unavailable; retaining [{}] in recovery manifest (re-run 'pacgate uninstall' once WSL is reachable, or pass '--no-wsl' if WSL was permanently uninstalled).",
                        failed_wsl_distros.join(", ")
                    );
                }
            }
        }
        if opts.verbose {
            if failed_wsl_distros.is_empty() {
                let _ = writeln!(out, "[3/5] WSL2 revert complete.");
            } else {
                let _ = writeln!(
                    out,
                    "[3/5] WSL2 revert incomplete; failed distro(s): [{}].",
                    failed_wsl_distros.join(", ")
                );
            }
        } else if !manifest.configured_wsl_distros.is_empty() || wsl_mutated {
            let base = if failed_wsl_distros.is_empty() {
                match lang {
                    UiLang::En => "   Remove settings from Linux",
                    UiLang::Fr => "   Nettoyer Linux",
                }
            } else {
                match lang {
                    UiLang::En => "   Clean up Linux",
                    UiLang::Fr => "   Nettoyer Linux",
                }
            };
            let label = format_wsl_label(lang, &manifest.configured_wsl_distros, base);
            let status = if failed_wsl_distros.is_empty() {
                lang.done()
            } else {
                lang.needs_attention()
            };
            let _ = writeln!(out, "{}", dot_row(&label, status));
        }
    }

    // Helper recovery manifest retaining only remaining uncleaned items (env & .wslconfig are
    // already reverted above).
    let make_remaining_manifest = |remaining_distros: Vec<String>| InstallManifest {
        schema: MANIFEST_SCHEMA_VERSION,
        installed_exe: manifest.installed_exe.clone(),
        port: manifest.port,
        user_agent_mode: manifest.user_agent_mode,
        managed_proxy_ports: Vec::new(),
        path_added_dir: None,
        pending_path_added_dirs: Vec::new(),
        env_managed: false,
        orig_http_proxy: None,
        orig_http_proxy_kind: None,
        orig_https_proxy: None,
        orig_https_proxy_kind: None,
        orig_no_proxy: None,
        orig_no_proxy_kind: None,
        wslconfig_managed: false,
        wslconfig_snapshot: WslConfigSnapshot::default(),
        configured_wsl_distros: remaining_distros,
        wsl_configured_port: manifest.wsl_configured_port,
    };

    if !failed_wsl_distros.is_empty() {
        let remaining_manifest = make_remaining_manifest(failed_wsl_distros.clone());
        persist_manifest(&ctx.manifest_path(), &remaining_manifest)?;
        return Err(SetupError::WslFailure(format!(
            "{INCOMPLETE_UNINSTALL_PREFIX} failed to clean WSL distro(s) [{}]; recovery manifest retained at '{}' — re-run 'pacgate uninstall' once WSL is reachable (or pass '--no-wsl' if WSL was uninstalled)",
            failed_wsl_distros.join(", "),
            ctx.manifest_path().display()
        )));
    }

    // 4. Remove binary unless --keep-binary (MSI true uninstall removes the file itself).
    //    Done BEFORE deleting the manifest so a locked/unexpected binary retains recovery state.
    if opts.keep_binary {
        if opts.verbose {
            let _ = writeln!(out, "[4/5] Keeping binary on disk (--keep-binary).");
        }
    } else {
        let target_exe = PathBuf::from(&manifest.installed_exe);
        if let Err(err) = remove_installed_binary(
            &target_exe,
            &ctx.current_exe,
            ctx.enforce_windows_paths,
            opts.verbose,
            lang,
            out,
        ) {
            let _ = persist_manifest(&ctx.manifest_path(), &make_remaining_manifest(Vec::new()));
            return Err(err);
        }
    }
    if !opts.verbose {
        let del_label = match lang {
            UiLang::En => "   Delete pacgate files",
            UiLang::Fr => "   Supprimer les fichiers de pacgate",
        };
        let status = if opts.keep_binary {
            lang.skipped()
        } else {
            lang.done()
        };
        let _ = writeln!(out, "{}", dot_row(del_label, status));
    }

    // 5. Remove install manifest and clean empty tmp folder once every component is removed.
    let _ = fs::remove_file(ctx.manifest_path());
    let _ = fs::remove_dir(ctx.state_dir.join("tmp"));
    if opts.verbose {
        let _ = writeln!(
            out,
            "[5/5] Removed install manifest {}.",
            ctx.manifest_path().display()
        );
    }

    let mut wsl_restart_deferred = false;
    if wsl_mutated {
        let restarted = handle_wsl_restart(
            opts.restart_wsl,
            opts.no_restart_wsl,
            opts.yes,
            ctx.is_interactive,
            opts.verbose,
            lang,
            &manifest.configured_wsl_distros,
            wsl,
            input,
            out,
        )
        .map_err(|err| match err {
            SetupError::WslFailure(msg) => {
                SetupError::WslFailure(format!("{WSL_RESTART_FAILED_PREFIX} {msg}"))
            }
            other => other,
        })?;
        wsl_restart_deferred = !restarted;
    }

    if opts.verbose {
        let _ = writeln!(out, "\nUninstall complete.");
    } else {
        let _ = writeln!(out);
        match (wsl_restart_deferred, lang) {
            (false, UiLang::En) => {
                let _ = writeln!(
                    out,
                    "pacgate has been removed. Reopen your apps and terminals to finish."
                );
            }
            (true, UiLang::En) => {
                let _ = writeln!(
                    out,
                    "pacgate has been removed. Restart WSL when ready, then reopen your apps."
                );
            }
            (false, UiLang::Fr) => {
                let _ = writeln!(
                    out,
                    "pacgate est désinstallé. Fermez puis rouvrez vos applications."
                );
            }
            (true, UiLang::Fr) => {
                let _ = writeln!(
                    out,
                    "pacgate est désinstallé. Redémarrez WSL plus tard, puis rouvrez vos applications."
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Executes `pacgate status`, reporting health of binary, task, listener, User env, and WSL2.
///
/// Uses the manifest port by default when neither an HKLM `ListenPort` lock nor an explicit
/// CLI `--port` override is present, while still flagging policy/CLI port drift.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn run_status<E, T, Wsl, P, Out>(
    resolved: &ResolvedPolicy,
    cli_port_override: Option<u16>,
    ctx: &SetupContext,
    env_store: &E,
    scheduler: &T,
    wsl: &Wsl,
    probe: &P,
    out: &mut Out,
) -> Result<ExitCode, SetupError>
where
    E: UserEnvStore,
    T: TaskScheduler,
    Wsl: WslController,
    P: LoopbackProbe,
    Out: Write,
{
    run_status_with_ui(
        resolved,
        cli_port_override,
        ctx,
        env_store,
        scheduler,
        wsl,
        probe,
        false,
        UiLang::detect(),
        out,
    )
}

/// Executes `pacgate status` with explicit verbosity and UI language selection.
#[allow(clippy::too_many_arguments)]
pub fn run_status_with_ui<E, T, Wsl, P, Out>(
    resolved: &ResolvedPolicy,
    cli_port_override: Option<u16>,
    ctx: &SetupContext,
    env_store: &E,
    scheduler: &T,
    wsl: &Wsl,
    probe: &P,
    verbose: bool,
    lang: UiLang,
    out: &mut Out,
) -> Result<ExitCode, SetupError>
where
    E: UserEnvStore,
    T: TaskScheduler,
    Wsl: WslController,
    P: LoopbackProbe,
    Out: Write,
{
    let task_name = ctx.task_name();
    let manifest = load_manifest_if_exists(&ctx.manifest_path())?;
    let port = if resolved.locked.listen_port || cli_port_override.is_some() {
        resolved.config.port
    } else {
        manifest.as_ref().map_or(resolved.config.port, |m| m.port)
    };
    let user_agent_mode = manifest
        .as_ref()
        .map_or(resolved.config.user_agent_mode, |m| m.user_agent_mode);
    let expected_proxy = loopback_proxy_url(port);
    let mut healthy = true;
    let ver = env!("CARGO_PKG_VERSION");

    // 1. Policy & Manifest
    let exe_ok = match manifest {
        Some(ref m) => {
            let exists = Path::new(&m.installed_exe).is_file();
            if !exists || m.port != port {
                healthy = false;
            }
            exists && m.port == port
        }
        None => {
            healthy = false;
            false
        }
    };

    // 2. Scheduled Task
    let task_state = scheduler.query_task(&task_name)?;
    let task_ok = matches!(task_state, TaskState::Running | TaskState::Ready);
    if !task_ok {
        healthy = false;
    }

    // 3. Loopback Listener
    let listening = probe.is_listening(port);
    if !listening {
        healthy = false;
    }

    // 4. Windows User Environment
    let env_expected = manifest.as_ref().is_none_or(|m| m.env_managed);
    let http_val = env_store.get_var("HTTP_PROXY")?.map(|e| e.value);
    let https_val = env_store.get_var("HTTPS_PROXY")?.map(|e| e.value);
    let no_val = env_store.get_var("NO_PROXY")?.map(|e| e.value);
    let http_ok = http_val.as_deref() == Some(expected_proxy.as_str());
    let https_ok = https_val.as_deref() == Some(expected_proxy.as_str());
    let no_ok = no_val.as_deref().is_some_and(has_default_no_proxy_entries);
    let env_ok = !env_expected || (http_ok && https_ok && no_ok);
    if !env_ok {
        healthy = false;
    }

    // 5. WSL2 Host & Distros
    let wsl_present = wsl.is_available();
    let mut wsl_cfg_ok = true;
    let mut wsl_distros_ok = true;
    let mut checked_distros: Vec<String> = Vec::new();
    let mut wsl_port_sync_pending = false;

    if verbose {
        let _ = writeln!(out, "=== pacgate {ver} status ===");
        let locked = resolved.locked.locked_names();
        let _ = writeln!(
            out,
            "  Policy: listen=127.0.0.1:{port}, off_vpn={}, user_agent={}, hklm_locks={}",
            resolved.config.off_vpn_policy.as_str(),
            user_agent_mode.as_str(),
            if locked.is_empty() {
                "none".to_owned()
            } else {
                locked.join(", ")
            }
        );

        match manifest {
            Some(ref m) => {
                let exe_exists = Path::new(&m.installed_exe).is_file();
                let _ = writeln!(
                    out,
                    "  [{}] Binary: {} (manifest port={})",
                    if exe_exists { "OK" } else { "MISSING" },
                    m.installed_exe,
                    m.port
                );
                if m.port != port {
                    let _ = writeln!(
                        out,
                        "  [WARN] Manifest port ({}) differs from active policy/requested port ({port}); re-run 'pacgate install'.",
                        m.port
                    );
                }
            }
            None => {
                let _ = writeln!(
                    out,
                    "  [MISSING] Install manifest not found at {} (run 'pacgate install')",
                    ctx.manifest_path().display()
                );
            }
        }

        let _ = writeln!(
            out,
            "  [{}] Scheduled Task '{task_name}': {task_state:?}",
            if task_ok { "OK" } else { "WARN" }
        );
        let _ = writeln!(
            out,
            "  [{}] Loopback listener 127.0.0.1:{port}: {}",
            if listening { "OK" } else { "DOWN" },
            if listening {
                "LISTENING"
            } else {
                "NOT LISTENING"
            }
        );

        let env_tag = if !env_expected {
            "INFO"
        } else if http_ok && https_ok && no_ok {
            "OK"
        } else {
            "WARN"
        };
        let _ = writeln!(
            out,
            "  [{env_tag}] HKCU\\Environment: HTTP_PROXY={}, HTTPS_PROXY={}, NO_PROXY={}",
            http_val.as_deref().unwrap_or("<unset>"),
            https_val.as_deref().unwrap_or("<unset>"),
            no_val.as_deref().unwrap_or("<unset>")
        );
    }

    if wsl_present {
        let ipv6_disabled = env_store.is_host_ipv6_disabled()?;
        let wsl_cfg = read_optional_file(&ctx.wslconfig_path())?
            .map(|c| inspect_wslconfig(&c))
            .unwrap_or_default();
        let auto_proxy_ok = wsl_cfg
            .auto_proxy
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("false"));
        let dns_ok = wsl_cfg
            .dns_tunneling
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let net_ok = if ipv6_disabled {
            wsl_cfg
                .networking_mode
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("consomme"))
        } else {
            wsl_cfg.networking_mode.as_deref().is_some_and(|v| {
                v.eq_ignore_ascii_case("consomme") || v.eq_ignore_ascii_case("mirrored")
            })
        };
        let wsl_managed = manifest.as_ref().is_some_and(|m| m.wslconfig_managed);
        let cfg_ok = auto_proxy_ok && dns_ok && net_ok;
        if wsl_managed && !cfg_ok {
            healthy = false;
            wsl_cfg_ok = false;
        }
        if verbose {
            let _ = writeln!(
                out,
                "  [{}] .wslconfig: networkingMode={}, dnsTunneling={}, autoProxy={} (host IPv6 disabled={ipv6_disabled})",
                if cfg_ok {
                    "OK"
                } else if wsl_managed {
                    "WARN"
                } else {
                    "INFO"
                },
                wsl_cfg.networking_mode.as_deref().unwrap_or("<unset>"),
                wsl_cfg.dns_tunneling.as_deref().unwrap_or("<unset>"),
                wsl_cfg.auto_proxy.as_deref().unwrap_or("<unset>")
            );
        }

        let distros_to_check: Vec<String> = match manifest {
            Some(ref m) if !m.configured_wsl_distros.is_empty() => m.configured_wsl_distros.clone(),
            _ => {
                let installed = wsl.list_distros()?;
                select_target_wsl_distros(&installed, &WslDistroTarget::DefaultOnly)?
            }
        };
        for distro in &distros_to_check {
            checked_distros.push(distro.clone());
            let is_managed_distro = manifest.as_ref().is_some_and(|m| {
                m.configured_wsl_distros
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(distro))
            });
            match wsl.check_distro_proxy(distro, port) {
                Ok(true) => {
                    if verbose {
                        let _ = writeln!(
                            out,
                            "  [OK] WSL2 distro '{distro}': proxy configured for 127.0.0.1:{port}"
                        );
                    }
                }
                Ok(false) => {
                    if is_managed_distro {
                        healthy = false;
                        wsl_distros_ok = false;
                    }
                    if verbose {
                        let _ = writeln!(
                            out,
                            "  [{}] WSL2 distro '{distro}': proxy config missing or drifted",
                            if is_managed_distro { "WARN" } else { "INFO" }
                        );
                    }
                }
                Err(err) => {
                    if is_managed_distro {
                        healthy = false;
                        wsl_distros_ok = false;
                    }
                    if verbose {
                        let _ = writeln!(
                            out,
                            "  [{}] WSL2 distro '{distro}': health check failed ({err})",
                            if is_managed_distro { "WARN" } else { "INFO" }
                        );
                    }
                }
            }
        }
    } else if verbose {
        let _ = writeln!(
            out,
            "  [INFO] WSL2: not installed or no distributions found"
        );
    }

    if let Some(ref m) = manifest
        && !m.configured_wsl_distros.is_empty()
        && m.wsl_configured_port != Some(port)
    {
        healthy = false;
        wsl_port_sync_pending = true;
        if verbose {
            let recorded = m
                .wsl_configured_port
                .map_or_else(|| "pending".to_owned(), |p| p.to_string());
            let _ = writeln!(
                out,
                "  [WARN] WSL2 distro port sync pending (manifest wsl_configured_port={recorded}, expected={port}); run 'pacgate install' to reconcile"
            );
        }
    }

    if !verbose {
        let _ = writeln!(
            out,
            "{}",
            match lang {
                UiLang::En => format!("pacgate Status (v{ver})"),
                UiLang::Fr => format!("État de pacgate (v{ver})"),
            }
        );
        let _ = writeln!(out);

        if manifest.is_none() && task_state == TaskState::NotInstalled && !listening {
            match lang {
                UiLang::En => {
                    let _ = writeln!(out, "pacgate is not installed on your account yet.");
                    let _ = writeln!(
                        out,
                        "To set it up, run 'install.cmd' from the pacgate package."
                    );
                }
                UiLang::Fr => {
                    let _ = writeln!(out, "pacgate n'est pas encore installé sur votre compte.");
                    let _ = writeln!(
                        out,
                        "Pour l'installer, ouvrez 'install.cmd' depuis le paquet pacgate."
                    );
                }
            }
            return Ok(ExitCode::FAILURE);
        }

        let (lbl_inst, lbl_task, lbl_run, lbl_net, lbl_wsl_base) = match lang {
            UiLang::En => (
                "  Installed on your account",
                "  Automatic startup",
                "  Running on your computer",
                "  App network settings",
                "  Linux",
            ),
            UiLang::Fr => (
                "  Installé sur votre compte",
                "  Lancement au démarrage",
                "  Service actif sur votre poste",
                "  Réglages réseau des applications",
                "  Linux",
            ),
        };
        let _ = writeln!(
            out,
            "{}",
            dot_row(
                lbl_inst,
                if exe_ok {
                    lang.ok()
                } else {
                    lang.needs_update()
                }
            )
        );
        let _ = writeln!(
            out,
            "{}",
            dot_row(
                lbl_task,
                if task_ok {
                    lang.ok()
                } else {
                    lang.needs_attention()
                }
            )
        );
        let _ = writeln!(
            out,
            "{}",
            dot_row(lbl_run, if listening { lang.ok() } else { lang.stopped() })
        );
        let _ = writeln!(
            out,
            "{}",
            dot_row(
                lbl_net,
                if env_ok {
                    lang.ok()
                } else {
                    lang.needs_update()
                }
            )
        );
        if wsl_present {
            let wsl_label = format_wsl_label(lang, &checked_distros, lbl_wsl_base);
            let wsl_ok = wsl_cfg_ok && wsl_distros_ok && !wsl_port_sync_pending;
            let _ = writeln!(
                out,
                "{}",
                dot_row(
                    &wsl_label,
                    if wsl_ok {
                        lang.ok()
                    } else {
                        lang.needs_update()
                    }
                )
            );
        } else {
            let _ = writeln!(
                out,
                "{}",
                dot_row(
                    &format!("{lbl_wsl_base} (WSL)"),
                    lang.skipped_not_installed()
                )
            );
        }
        let _ = writeln!(out);
        if healthy {
            match lang {
                UiLang::En => {
                    let _ = writeln!(out, "Everything looks good.");
                    let _ = writeln!(
                        out,
                        "Need technical details for IT? Run: pacgate status --verbose"
                    );
                }
                UiLang::Fr => {
                    let _ = writeln!(out, "Tout fonctionne correctement.");
                    let _ = writeln!(out, "Détails pour le support : pacgate status --verbose");
                }
            }
        } else {
            match lang {
                UiLang::En => {
                    let _ = writeln!(out, "One or more items need attention.");
                    let _ = writeln!(out, "Run 'pacgate install' to repair automatically.");
                    let _ = writeln!(
                        out,
                        "Need technical details for IT? Run: pacgate status --verbose"
                    );
                }
                UiLang::Fr => {
                    let _ = writeln!(out, "Certains éléments demandent une vérification.");
                    let _ = writeln!(
                        out,
                        "Relancez 'pacgate install' pour réparer automatiquement."
                    );
                    let _ = writeln!(out, "Détails pour le support : pacgate status --verbose");
                }
            }
        }
    }

    Ok(if healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Strips Windows extended-length verbatim prefix (`\\?\C:\...` -> `C:\...`) ONLY for local
/// drive paths, leaving UNC verbatim paths (`\\?\UNC\...`) intact so UNC validation rejects them.
#[must_use]
pub(crate) fn strip_windows_verbatim_drive_prefix(raw: &str) -> &str {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
            && matches!(bytes.get(2), Some(b'\\') | Some(b'/'))
        {
            return rest;
        }
    }
    raw
}

fn normalize_local_dir_path(path: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    let stripped = strip_windows_verbatim_drive_prefix(s.trim());
    // Trim redundant trailing slashes except on a bare drive root like `C:\` or POSIX `/`.
    let cleaned = if stripped.len() > 3
        || (stripped.len() > 1 && stripped.as_bytes().get(1) != Some(&b':'))
    {
        stripped.trim_end_matches(['\\', '/'])
    } else {
        stripped
    };
    PathBuf::from(cleaned)
}

fn normalize_local_exe_path(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(s) => PathBuf::from(strip_windows_verbatim_drive_prefix(s.trim())),
        None => path.to_path_buf(),
    }
}

fn has_managed_exe_stem(path: &Path) -> bool {
    path.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("pacgate"))
}

fn resolve_target_paths(
    opts: &InstallCliOptions,
    ctx: &SetupContext,
) -> Result<(PathBuf, PathBuf), SetupError> {
    if opts.in_place {
        let exe = normalize_local_exe_path(&ctx.current_exe);
        if !has_managed_exe_stem(&exe) {
            return Err(SetupError::InvalidExecutablePath(format!(
                "--in-place requires the executable to be named '{INSTALLED_EXE_FILENAME}' (got '{}'); rename it to '{INSTALLED_EXE_FILENAME}' or omit '--in-place' to install a copy",
                exe.display()
            )));
        }
        let parent = exe
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                SetupError::InvalidExecutablePath(
                    "current executable has no parent directory".to_owned(),
                )
            })?
            .to_path_buf();
        return Ok((normalize_local_dir_path(&parent), exe));
    }

    let raw_dir = opts
        .install_dir
        .clone()
        .unwrap_or_else(|| ctx.default_install_dir.clone());
    let dir = normalize_local_dir_path(&raw_dir);
    let exe = dir.join(INSTALLED_EXE_FILENAME);
    Ok((dir, exe))
}

fn path_to_utf8(path: &Path) -> Result<&str, SetupError> {
    path.to_str()
        .ok_or_else(|| SetupError::InvalidInstallDir("path is not valid UTF-8".to_owned()))
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return ca == cb;
    }
    if cfg!(windows) {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    } else {
        a == b
    }
}

fn install_binary_atomically(
    source_exe: &Path,
    install_dir: &Path,
    target_exe: &Path,
) -> Result<(), SetupError> {
    fs::create_dir_all(install_dir).map_err(|e| {
        SetupError::Io(format!(
            "failed to create install directory '{}': {e}",
            install_dir.display()
        ))
    })?;

    let staged = install_dir.join(format!("{INSTALLED_EXE_FILENAME}.new"));
    let backup = install_dir.join(format!("{INSTALLED_EXE_FILENAME}.old"));
    let _ = fs::remove_file(&staged);
    let _ = fs::remove_file(&backup);

    fs::copy(source_exe, &staged).map_err(|e| {
        SetupError::Io(format!(
            "failed to stage binary '{}' -> '{}': {e}",
            source_exe.display(),
            staged.display()
        ))
    })?;

    let moved_existing = if target_exe.exists() {
        fs::rename(target_exe, &backup).map_err(|e| {
            let _ = fs::remove_file(&staged);
            SetupError::BinaryInUse(format!(
                "unable to replace '{}': {e} (stop running pacgate instances and retry)",
                target_exe.display()
            ))
        })?;
        true
    } else {
        false
    };

    if let Err(e) = fs::rename(&staged, target_exe) {
        if moved_existing {
            let _ = fs::rename(&backup, target_exe);
        }
        let _ = fs::remove_file(&staged);
        return Err(SetupError::Io(format!(
            "failed to move staged binary into '{}': {e}",
            target_exe.display()
        )));
    }

    if moved_existing && fs::remove_file(&backup).is_err() {
        let _ = schedule_delete_on_reboot(&backup);
    }
    Ok(())
}

fn remove_installed_binary<Out: Write>(
    target_exe: &Path,
    current_exe: &Path,
    enforce_windows_paths: bool,
    verbose: bool,
    lang: UiLang,
    out: &mut Out,
) -> Result<(), SetupError> {
    if enforce_windows_paths {
        let utf8 = path_to_utf8(target_exe)?;
        validate_windows_exe_path(utf8)?;
    }
    if !has_managed_exe_stem(target_exe) {
        return Err(SetupError::InvalidExecutablePath(format!(
            "refusing to delete unexpected binary path '{}' from install manifest",
            target_exe.display()
        )));
    }

    if !target_exe.exists() {
        if verbose {
            let _ = writeln!(
                out,
                "[4/5] Binary already removed ({}).",
                target_exe.display()
            );
        }
        return Ok(());
    }

    let is_self = paths_refer_to_same_file(target_exe, current_exe);
    if !is_self && fs::remove_file(target_exe).is_ok() {
        if verbose {
            let _ = writeln!(out, "[4/5] Removed binary {}.", target_exe.display());
        }
        if let Some(parent) = target_exe.parent() {
            let _ = fs::remove_dir(parent);
        }
        return Ok(());
    }

    // Running from the installed binary itself (or brief Windows file lock): rename aside so
    // `pacgate.exe` disappears immediately, then attempt reboot-delete if elevated.
    let old_path = target_exe.with_file_name(format!("{INSTALLED_EXE_FILENAME}.old"));
    let _ = fs::remove_file(&old_path);
    match fs::rename(target_exe, &old_path) {
        Ok(()) => {
            if schedule_delete_on_reboot(&old_path).unwrap_or(false) {
                if verbose {
                    let _ = writeln!(
                        out,
                        "[4/5] Renamed running binary to {} and scheduled deletion on next reboot.",
                        old_path.display()
                    );
                }
            } else if verbose {
                let _ = writeln!(
                    out,
                    "[4/5] Renamed running binary to {}; delete this file after exiting (or re-running install cleans it automatically).",
                    old_path.display()
                );
            } else {
                let _ = writeln!(
                    out,
                    "{}",
                    match lang {
                        UiLang::En =>
                            "   Note: one old file will finish cleaning up after you close this window.",
                        UiLang::Fr =>
                            "   Note : un ancien fichier pourra être supprimé après la fermeture de cette fenêtre.",
                    }
                );
            }
            Ok(())
        }
        Err(e) => Err(SetupError::BinaryInUse(format!(
            "unable to remove '{}': {e}",
            target_exe.display()
        ))),
    }
}

fn restore_env_snapshot<E: UserEnvStore>(
    env_store: &E,
    name: &str,
    snapshot: Option<&EnvEntry>,
) -> Result<(), SetupError> {
    match snapshot {
        Some(entry) => env_store.set_var(name, entry),
        None => env_store.delete_var(name),
    }
}

fn revert_single_proxy_var<E: UserEnvStore>(
    env_store: &E,
    name: &str,
    managed_urls: &[String],
    original: Option<&str>,
    original_kind: Option<EnvValueKind>,
) -> Result<bool, SetupError> {
    let Some(cur) = env_store.get_var(name)? else {
        return Ok(false);
    };
    if !managed_urls
        .iter()
        .any(|u| cur.value.eq_ignore_ascii_case(u))
    {
        // User manually pointed this variable elsewhere after install; leave untouched.
        return Ok(false);
    }
    match original {
        Some(orig) => {
            env_store.set_var(
                name,
                &EnvEntry {
                    value: orig.to_owned(),
                    kind: original_kind.unwrap_or(cur.kind),
                },
            )?;
        }
        None => {
            env_store.delete_var(name)?;
        }
    }
    Ok(true)
}

fn has_default_no_proxy_entries(raw: &str) -> bool {
    DEFAULT_NO_PROXY_ENTRIES.iter().all(|req| {
        raw.split(',')
            .map(str::trim)
            .any(|item| item.eq_ignore_ascii_case(req))
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_wsl_restart<Wsl: WslController, In: BufRead, Out: Write>(
    restart_wsl: bool,
    no_restart_wsl: bool,
    yes: bool,
    is_interactive: bool,
    verbose: bool,
    lang: UiLang,
    distros: &[String],
    wsl: &Wsl,
    input: &mut In,
    out: &mut Out,
) -> Result<bool, SetupError> {
    if restart_wsl {
        wsl.shutdown_wsl()?;
        if verbose {
            let _ = writeln!(out, "Restarted WSL2 (wsl --shutdown).");
        } else {
            let label = match lang {
                UiLang::En => "   Restart WSL",
                UiLang::Fr => "   Redémarrer WSL",
            };
            let _ = writeln!(out, "{}", dot_row(label, lang.done()));
        }
        return Ok(true);
    }
    if no_restart_wsl || yes || !is_interactive {
        if verbose {
            let _ = writeln!(
                out,
                "Note: run 'wsl --shutdown' to apply WSL2 changes to any currently running Linux shells."
            );
        }
        return Ok(false);
    }

    if verbose {
        let _ = write!(
            out,
            "Restart WSL2 now ('wsl --shutdown') to apply changes? [y/N]: "
        );
    } else {
        let target = if distros.is_empty() {
            "WSL".to_owned()
        } else {
            distros.join(", ")
        };
        let _ = writeln!(out);
        match lang {
            UiLang::En => {
                let _ = writeln!(out, "   To apply these changes, WSL needs a quick restart.");
                let _ = write!(
                    out,
                    "   Save any open work in {target} first. Restart now? [y/N]: "
                );
            }
            UiLang::Fr => {
                let _ = writeln!(out, "   Pour appliquer les réglages, WSL doit redémarrer.");
                let _ = write!(
                    out,
                    "   Enregistrez votre travail dans {target}. Redémarrer ? [o/N] : "
                );
            }
        }
    }
    let _ = out.flush();
    let mut answer = String::new();
    if input.read_line(&mut answer).is_ok()
        && is_yes_answer(&answer, if verbose { UiLang::En } else { lang })
    {
        wsl.shutdown_wsl()?;
        if verbose {
            let _ = writeln!(out, "Restarted WSL2 (wsl --shutdown).");
        } else {
            let label = match lang {
                UiLang::En => "   Restart WSL",
                UiLang::Fr => "   Redémarrer WSL",
            };
            let _ = writeln!(out, "{}", dot_row(label, lang.done()));
        }
        return Ok(true);
    }
    if verbose {
        let _ = writeln!(
            out,
            "Skipped WSL2 restart. Run 'wsl --shutdown' whenever you are ready."
        );
    } else {
        let _ = writeln!(
            out,
            "{}",
            match lang {
                UiLang::En => "   Skipped. Restart WSL later whenever you are ready.",
                UiLang::Fr => "   Ignoré. Vous pourrez redémarrer WSL plus tard.",
            }
        );
    }
    Ok(false)
}

fn wait_for_port_listening<P: LoopbackProbe>(probe: &P, port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if probe.is_listening(port) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn wait_for_port_stopped<P: LoopbackProbe>(probe: &P, port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while probe.is_listening(port) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(150));
    }
}

fn persist_manifest(path: &Path, manifest: &InstallManifest) -> Result<(), SetupError> {
    let serialized = manifest.serialize()?;
    write_file_atomically(path, &serialized)
}

pub(crate) fn load_manifest_if_exists(path: &Path) -> Result<Option<InstallManifest>, SetupError> {
    match read_optional_file(path)? {
        Some(raw) => Ok(Some(InstallManifest::parse(&raw)?)),
        None => Ok(None),
    }
}

fn read_optional_file(path: &Path) -> Result<Option<String>, SetupError> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(Some(content)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(SetupError::Io(format!(
            "failed to read '{}': {err}",
            path.display()
        ))),
    }
}

/// Monotonic + timestamped nonce preventing `create_new(true)` filename collisions even under
/// Windows' coarse 15ms `SystemTime` granularity.
fn next_temp_nonce() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{}-{nanos}-{seq}", std::process::id())
}

fn write_file_atomically(path: &Path, content: &str) -> Result<(), SetupError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            SetupError::Io(format!(
                "failed to create parent directory '{}': {e}",
                parent.display()
            ))
        })?;
    }
    let nonce = next_temp_nonce();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pacgate");
    let tmp_path = path.with_file_name(format!(".{file_name}.{nonce}.tmp"));

    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|e| {
            SetupError::Io(format!(
                "failed to create staging file '{}': {e}",
                tmp_path.display()
            ))
        })?;
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(SetupError::Io(format!(
            "failed to write '{}': {e}",
            tmp_path.display()
        )));
    }
    drop(file);

    // Single-step atomic replacement on both POSIX (`rename(2)`) and Windows NTFS
    // (`SetFileInformationByHandle` / `MoveFileExW` with `ReplaceIfExists = TRUE` inside
    // `std::fs::rename`), ensuring `install-state.ini` and `.wslconfig` are never absent.
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SetupError::Io(format!(
            "failed to replace '{}': {e}",
            path.display()
        )));
    }
    Ok(())
}

/// Parses `schtasks.exe /Query /TN <name> /FO CSV /NH` stdout into a locale-aware [`TaskState`].
///
/// Supports both English (`Running`, `Ready`, `Disabled`) and French (`En cours d'exécution`,
/// `Prêt`, `Désactivé`) Windows outputs.
#[cfg(any(windows, test))]
#[must_use]
pub fn parse_schtasks_query_csv(stdout: &str) -> TaskState {
    let Some(first_line) = stdout.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return TaskState::NotInstalled;
    };
    let fields = parse_csv_line(first_line);
    let Some(raw_status) = fields.get(2).map(|s| s.trim()) else {
        return TaskState::Unknown(first_line.to_owned());
    };
    let lower = raw_status.to_lowercase();
    if lower == "running" || lower.starts_with("en cours") {
        TaskState::Running
    } else if lower == "ready" || lower == "prêt" || lower == "pret" {
        TaskState::Ready
    } else if lower == "disabled" || lower == "désactivé" || lower == "desactive" {
        TaskState::Disabled
    } else {
        TaskState::Unknown(raw_status.to_owned())
    }
}

#[cfg(any(windows, test))]
fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    out.push(cur);
    out
}

/// Decodes raw bytes captured from `wsl.exe` stdout, handling both UTF-8 (`WSL_UTF8=1`) and
/// UTF-16LE (with or without BOM, emitted by older WSL builds).
#[cfg(any(windows, test))]
#[must_use]
pub fn decode_wsl_output(bytes: &[u8]) -> String {
    let looks_utf16le = bytes.starts_with(&[0xFF, 0xFE])
        || (bytes.len() >= 4
            && bytes.len() % 2 == 0
            && bytes
                .iter()
                .skip(1)
                .step_by(2)
                .take(16)
                .filter(|&&b| b == 0)
                .count()
                >= 2);

    if looks_utf16le {
        let slice = bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes);
        let mut units = Vec::with_capacity(slice.len() / 2);
        for pair in slice.chunks_exact(2) {
            let lo = pair.first().copied().unwrap_or(0);
            let hi = pair.get(1).copied().unwrap_or(0);
            units.push(u16::from_le_bytes([lo, hi]));
        }
        return String::from_utf16_lossy(&units);
    }

    let utf8 = String::from_utf8_lossy(bytes);
    utf8.strip_prefix('\u{feff}').unwrap_or(&utf8).to_owned()
}

#[cfg(windows)]
mod platform {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    use pacgate_core::error::SetupError;
    use pacgate_core::setup::env_block::{
        is_internal_wsl_distro, parse_wsl_list_verbose, validate_wsl_distro_name, wsl_apply_script,
        wsl_check_script, wsl_remove_script,
    };
    use pacgate_core::setup::task_xml::{encode_task_xml_utf16le, validate_windows_install_dir};
    use pacgate_core::setup::{TaskScheduler, TaskState, WslController, WslDistroInfo};

    use super::{decode_wsl_output, next_temp_nonce, parse_schtasks_query_csv};

    fn format_schtasks_output(output: &std::process::Output) -> String {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        match (stderr.is_empty(), stdout.is_empty()) {
            (false, true) => stderr,
            (true, false) => stdout,
            (false, false) => format!("{stderr} | {stdout}"),
            (true, true) => String::new(),
        }
    }

    /// Resolves `%SystemRoot%\System32\<exe>` strictly (never relying on `PATH` search order).
    fn system32_exe(binary: &str) -> PathBuf {
        if let Some(root) = std::env::var_os("SystemRoot")
            && let Some(s) = root.to_str()
            && validate_windows_install_dir(s).is_ok()
        {
            return PathBuf::from(s).join("System32").join(binary);
        }
        PathBuf::from(r"C:\Windows\System32").join(binary)
    }

    /// RAII guard removing the temporary Task Scheduler XML file unconditionally on drop.
    struct TempXmlGuard {
        path: PathBuf,
    }

    impl Drop for TempXmlGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    /// Windows Task Scheduler adapter invoking `%SystemRoot%\System32\schtasks.exe` with discrete argv.
    #[derive(Debug, Clone)]
    pub struct WinTaskScheduler {
        tmp_dir: PathBuf,
    }

    impl WinTaskScheduler {
        #[must_use]
        pub fn new(state_dir: PathBuf) -> Self {
            Self {
                tmp_dir: state_dir.join("tmp"),
            }
        }
    }

    impl TaskScheduler for WinTaskScheduler {
        fn query_task(&self, name: &str) -> Result<TaskState, SetupError> {
            let output = Command::new(system32_exe("schtasks.exe"))
                .args(["/Query", "/TN", name, "/FO", "CSV", "/NH"])
                .output()
                .map_err(|e| {
                    SetupError::TaskSchedulerFailure(format!("failed to invoke schtasks.exe: {e}"))
                })?;

            if !output.status.success() {
                return Ok(TaskState::NotInstalled);
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            Ok(parse_schtasks_query_csv(&stdout))
        }

        fn create_task_from_xml(&self, name: &str, xml: &str) -> Result<(), SetupError> {
            fs::create_dir_all(&self.tmp_dir).map_err(|e| {
                SetupError::TaskSchedulerFailure(format!(
                    "failed to create temp XML dir '{}': {e}",
                    self.tmp_dir.display()
                ))
            })?;
            let xml_path = self.tmp_dir.join(format!("task-{}.xml", next_temp_nonce()));

            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&xml_path)
                .map_err(|e| {
                    SetupError::TaskSchedulerFailure(format!("failed to create temp XML: {e}"))
                })?;
            let _guard = TempXmlGuard {
                path: xml_path.clone(),
            };
            let xml_utf16 = encode_task_xml_utf16le(xml);
            f.write_all(&xml_utf16).map_err(|e| {
                SetupError::TaskSchedulerFailure(format!("failed to write temp XML: {e}"))
            })?;
            drop(f);

            let output = Command::new(system32_exe("schtasks.exe"))
                .arg("/Create")
                .arg("/TN")
                .arg(name)
                .arg("/XML")
                .arg(&xml_path)
                .arg("/F")
                .output()
                .map_err(|e| {
                    SetupError::TaskSchedulerFailure(format!(
                        "failed to invoke schtasks.exe /Create: {e}"
                    ))
                })?;

            if !output.status.success() {
                return Err(SetupError::TaskSchedulerFailure(format!(
                    "schtasks /Create failed (exit {:?}): {}",
                    output.status.code(),
                    format_schtasks_output(&output)
                )));
            }
            Ok(())
        }

        fn start_task(&self, name: &str) -> Result<(), SetupError> {
            let output = Command::new(system32_exe("schtasks.exe"))
                .args(["/Run", "/TN", name])
                .output()
                .map_err(|e| {
                    SetupError::TaskSchedulerFailure(format!(
                        "failed to invoke schtasks.exe /Run: {e}"
                    ))
                })?;
            if !output.status.success() {
                return Err(SetupError::TaskSchedulerFailure(format!(
                    "schtasks /Run failed (exit {:?}): {}",
                    output.status.code(),
                    format_schtasks_output(&output)
                )));
            }
            Ok(())
        }

        fn stop_task(&self, name: &str) -> Result<(), SetupError> {
            let _ = Command::new(system32_exe("schtasks.exe"))
                .args(["/End", "/TN", name])
                .output()
                .map_err(|e| {
                    SetupError::TaskSchedulerFailure(format!(
                        "failed to invoke schtasks.exe /End: {e}"
                    ))
                })?;
            Ok(())
        }

        fn delete_task(&self, name: &str) -> Result<(), SetupError> {
            let output = Command::new(system32_exe("schtasks.exe"))
                .args(["/Delete", "/TN", name, "/F"])
                .output()
                .map_err(|e| {
                    SetupError::TaskSchedulerFailure(format!(
                        "failed to invoke schtasks.exe /Delete: {e}"
                    ))
                })?;
            if !output.status.success() {
                // Treat already-absent task as clean idempotent delete.
                if self.query_task(name)? == TaskState::NotInstalled {
                    return Ok(());
                }
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(SetupError::TaskSchedulerFailure(format!(
                    "schtasks /Delete failed (exit {:?}): {}",
                    output.status.code(),
                    stderr.trim()
                )));
            }
            Ok(())
        }
    }

    /// Windows WSL2 controller invoking `%SystemRoot%\System32\wsl.exe` with static POSIX `sh`
    /// scripts piped over stdin (zero shell interpolation of distro names or paths).
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinWslController;

    impl WinWslController {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }

        fn run_distro_script(
            &self,
            distro: &str,
            script: &str,
            port_arg: Option<u16>,
        ) -> Result<bool, SetupError> {
            validate_wsl_distro_name(distro)?;
            if is_internal_wsl_distro(distro) {
                return Err(SetupError::InvalidDistroName(format!(
                    "{distro} (internal runtime distribution cannot be modified)"
                )));
            }
            let mut cmd = Command::new(system32_exe("wsl.exe"));
            cmd.env("WSL_UTF8", "1")
                .args(["-d", distro, "-u", "root", "--", "sh", "-s"]);
            if let Some(port) = port_arg {
                cmd.args(["--", &port.to_string()]);
            }
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|e| {
                SetupError::WslFailure(format!("failed to invoke wsl.exe for '{distro}': {e}"))
            })?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(script.as_bytes()).map_err(|e| {
                    SetupError::WslFailure(format!("failed piping script to '{distro}': {e}"))
                })?;
            }
            let output = child.wait_with_output().map_err(|e| {
                SetupError::WslFailure(format!("failed waiting on wsl.exe for '{distro}': {e}"))
            })?;
            Ok(output.status.success())
        }
    }

    impl WslController for WinWslController {
        fn is_available(&self) -> bool {
            let exe = system32_exe("wsl.exe");
            if !exe.is_file() {
                return false;
            }
            Command::new(exe)
                .env("WSL_UTF8", "1")
                .args(["-l", "-v"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }

        fn list_distros(&self) -> Result<Vec<WslDistroInfo>, SetupError> {
            let output = Command::new(system32_exe("wsl.exe"))
                .env("WSL_UTF8", "1")
                .args(["-l", "-v"])
                .output()
                .map_err(|e| {
                    SetupError::WslFailure(format!("failed to invoke wsl.exe -l -v: {e}"))
                })?;
            if !output.status.success() {
                let stderr = decode_wsl_output(&output.stderr);
                return Err(SetupError::WslFailure(format!(
                    "wsl.exe -l -v failed (exit {:?}): {}",
                    output.status.code(),
                    stderr.trim()
                )));
            }
            let text = decode_wsl_output(&output.stdout);
            Ok(parse_wsl_list_verbose(&text))
        }

        fn apply_distro_proxy(&self, distro: &str, port: u16) -> Result<(), SetupError> {
            if !self.run_distro_script(distro, wsl_apply_script(), Some(port))? {
                return Err(SetupError::WslFailure(format!(
                    "failed to apply proxy configuration inside WSL distro '{distro}'"
                )));
            }
            Ok(())
        }

        fn remove_distro_proxy(&self, distro: &str) -> Result<(), SetupError> {
            if !self.run_distro_script(distro, wsl_remove_script(), None)? {
                return Err(SetupError::WslFailure(format!(
                    "failed to remove proxy configuration from WSL distro '{distro}'"
                )));
            }
            Ok(())
        }

        fn check_distro_proxy(&self, distro: &str, port: u16) -> Result<bool, SetupError> {
            self.run_distro_script(distro, wsl_check_script(), Some(port))
        }

        fn shutdown_wsl(&self) -> Result<(), SetupError> {
            let output = Command::new(system32_exe("wsl.exe"))
                .arg("--shutdown")
                .output()
                .map_err(|e| {
                    SetupError::WslFailure(format!("failed to invoke wsl.exe --shutdown: {e}"))
                })?;
            if !output.status.success() {
                let stderr = decode_wsl_output(&output.stderr);
                return Err(SetupError::WslFailure(format!(
                    "wsl.exe --shutdown failed (exit {:?}): {}",
                    output.status.code(),
                    stderr.trim()
                )));
            }
            Ok(())
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use std::path::PathBuf;

    use pacgate_core::error::SetupError;
    use pacgate_core::setup::{TaskScheduler, TaskState, WslController, WslDistroInfo};

    /// Non-Windows stub for [`TaskScheduler`].
    #[derive(Debug, Clone)]
    pub struct WinTaskScheduler;

    impl WinTaskScheduler {
        #[must_use]
        pub fn new(_state_dir: PathBuf) -> Self {
            Self
        }
    }

    impl TaskScheduler for WinTaskScheduler {
        fn query_task(&self, _name: &str) -> Result<TaskState, SetupError> {
            Ok(TaskState::NotInstalled)
        }

        fn create_task_from_xml(&self, _name: &str, _xml: &str) -> Result<(), SetupError> {
            Err(SetupError::TaskSchedulerFailure(
                "Windows Task Scheduler is only available on Windows".to_owned(),
            ))
        }

        fn start_task(&self, _name: &str) -> Result<(), SetupError> {
            Err(SetupError::TaskSchedulerFailure(
                "Windows Task Scheduler is only available on Windows".to_owned(),
            ))
        }

        fn stop_task(&self, _name: &str) -> Result<(), SetupError> {
            Ok(())
        }

        fn delete_task(&self, _name: &str) -> Result<(), SetupError> {
            Ok(())
        }
    }

    /// Non-Windows stub for [`WslController`].
    #[derive(Debug, Default, Clone, Copy)]
    pub struct WinWslController;

    impl WinWslController {
        #[must_use]
        pub const fn new() -> Self {
            Self
        }
    }

    impl WslController for WinWslController {
        fn is_available(&self) -> bool {
            false
        }

        fn list_distros(&self) -> Result<Vec<WslDistroInfo>, SetupError> {
            Ok(Vec::new())
        }

        fn apply_distro_proxy(&self, _distro: &str, _port: u16) -> Result<(), SetupError> {
            Err(SetupError::WslFailure(
                "WSL2 management is only available on Windows".to_owned(),
            ))
        }

        fn remove_distro_proxy(&self, _distro: &str) -> Result<(), SetupError> {
            Ok(())
        }

        fn check_distro_proxy(&self, _distro: &str, _port: u16) -> Result<bool, SetupError> {
            Ok(false)
        }

        fn shutdown_wsl(&self) -> Result<(), SetupError> {
            Ok(())
        }
    }
}

pub use platform::{WinTaskScheduler, WinWslController};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::ui::UiLang;
    use pacgate_core::SecretBytes;
    use pacgate_core::error::{AuthError, DnsError, PacError, SetupError};
    use pacgate_core::policy::{CliOverrides, HklmPolicyOverrides, resolve_policy};
    use pacgate_core::setup::{
        EnvEntry, EnvValueKind, TaskScheduler, TaskState, UserEnvStore, WslController,
        WslDistroInfo, WslDistroTarget, WslNetworkingChoice,
    };
    use pacgate_core::traits::{
        AuthPackage, AuthSession, AuthStep, CnameResolver, IeProxySnapshot, KerberosAuth,
        PacResolution, PacResolver, PacSource, ProxyHop,
    };

    use crate::cli::{InstallCliOptions, UninstallCliOptions};

    use super::{
        LoopbackProbe, SetupContext, decode_wsl_output, parse_schtasks_query_csv, run_install,
        run_status, run_uninstall,
    };

    struct MockEnv {
        vars: Mutex<HashMap<String, EnvEntry>>,
        fail_set_for: Mutex<Option<String>>,
        broadcasts: AtomicUsize,
        ipv6_disabled: bool,
    }

    impl MockEnv {
        fn new(ipv6_disabled: bool) -> Self {
            Self {
                vars: Mutex::new(HashMap::new()),
                fail_set_for: Mutex::new(None),
                broadcasts: AtomicUsize::new(0),
                ipv6_disabled,
            }
        }

        fn seed(&self, name: &str, value: &str, kind: EnvValueKind) {
            self.vars.lock().expect("lock").insert(
                name.to_ascii_lowercase(),
                EnvEntry {
                    value: value.to_owned(),
                    kind,
                },
            );
        }

        fn get(&self, name: &str) -> Option<EnvEntry> {
            self.vars
                .lock()
                .expect("lock")
                .get(&name.to_ascii_lowercase())
                .cloned()
        }
    }

    impl UserEnvStore for MockEnv {
        fn get_var(&self, name: &str) -> Result<Option<EnvEntry>, SetupError> {
            Ok(self.get(name))
        }

        fn set_var(&self, name: &str, entry: &EnvEntry) -> Result<(), SetupError> {
            if self
                .fail_set_for
                .lock()
                .expect("lock")
                .as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case(name))
            {
                return Err(SetupError::EnvStoreFailure(format!(
                    "injected set_var failure for '{name}'"
                )));
            }
            self.vars
                .lock()
                .expect("lock")
                .insert(name.to_ascii_lowercase(), entry.clone());
            Ok(())
        }

        fn delete_var(&self, name: &str) -> Result<(), SetupError> {
            self.vars
                .lock()
                .expect("lock")
                .remove(&name.to_ascii_lowercase());
            Ok(())
        }

        fn broadcast_change(&self) -> Result<(), SetupError> {
            self.broadcasts.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn is_host_ipv6_disabled(&self) -> Result<bool, SetupError> {
            Ok(self.ipv6_disabled)
        }
    }

    struct MockScheduler {
        tasks: Mutex<HashMap<String, TaskState>>,
        last_xml: Mutex<Option<String>>,
        listening_flag: std::sync::Arc<AtomicBool>,
    }

    impl MockScheduler {
        fn new(listening_flag: std::sync::Arc<AtomicBool>) -> Self {
            Self {
                tasks: Mutex::new(HashMap::new()),
                last_xml: Mutex::new(None),
                listening_flag,
            }
        }
    }

    impl TaskScheduler for MockScheduler {
        fn query_task(&self, name: &str) -> Result<TaskState, SetupError> {
            Ok(self
                .tasks
                .lock()
                .expect("lock")
                .get(&name.to_ascii_lowercase())
                .cloned()
                .unwrap_or(TaskState::NotInstalled))
        }

        fn create_task_from_xml(&self, name: &str, xml: &str) -> Result<(), SetupError> {
            *self.last_xml.lock().expect("lock") = Some(xml.to_owned());
            self.tasks
                .lock()
                .expect("lock")
                .insert(name.to_ascii_lowercase(), TaskState::Ready);
            Ok(())
        }

        fn start_task(&self, name: &str) -> Result<(), SetupError> {
            self.tasks
                .lock()
                .expect("lock")
                .insert(name.to_ascii_lowercase(), TaskState::Running);
            self.listening_flag.store(true, Ordering::SeqCst);
            Ok(())
        }

        fn stop_task(&self, name: &str) -> Result<(), SetupError> {
            let mut tasks = self.tasks.lock().expect("lock");
            if let Some(s) = tasks.get_mut(&name.to_ascii_lowercase())
                && *s == TaskState::Running
            {
                *s = TaskState::Ready;
            }
            let any_running = tasks.values().any(|s| *s == TaskState::Running);
            self.listening_flag.store(any_running, Ordering::SeqCst);
            Ok(())
        }

        fn delete_task(&self, name: &str) -> Result<(), SetupError> {
            let mut tasks = self.tasks.lock().expect("lock");
            tasks.remove(&name.to_ascii_lowercase());
            let any_running = tasks.values().any(|s| *s == TaskState::Running);
            self.listening_flag.store(any_running, Ordering::SeqCst);
            Ok(())
        }
    }

    struct MockWsl {
        available: bool,
        distros: Vec<WslDistroInfo>,
        configured_ports: Mutex<HashMap<String, u16>>,
        fail_apply_for: Mutex<Option<String>>,
        fail_remove_for: Mutex<Option<String>>,
        shutdowns: AtomicUsize,
    }

    impl MockWsl {
        fn with_ubuntu() -> Self {
            Self {
                available: true,
                distros: vec![
                    WslDistroInfo {
                        name: "Ubuntu-26.04".to_owned(),
                        is_default: true,
                        version: 2,
                    },
                    WslDistroInfo {
                        name: "docker-desktop".to_owned(),
                        is_default: false,
                        version: 2,
                    },
                ],
                configured_ports: Mutex::new(HashMap::new()),
                fail_apply_for: Mutex::new(None),
                fail_remove_for: Mutex::new(None),
                shutdowns: AtomicUsize::new(0),
            }
        }
    }

    impl WslController for MockWsl {
        fn is_available(&self) -> bool {
            self.available
        }

        fn list_distros(&self) -> Result<Vec<WslDistroInfo>, SetupError> {
            Ok(self.distros.clone())
        }

        fn apply_distro_proxy(&self, distro: &str, port: u16) -> Result<(), SetupError> {
            if self
                .fail_apply_for
                .lock()
                .expect("lock")
                .as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case(distro))
            {
                return Err(SetupError::WslFailure(format!(
                    "injected apply failure for '{distro}'"
                )));
            }
            self.configured_ports
                .lock()
                .expect("lock")
                .insert(distro.to_owned(), port);
            Ok(())
        }

        fn remove_distro_proxy(&self, distro: &str) -> Result<(), SetupError> {
            if self
                .fail_remove_for
                .lock()
                .expect("lock")
                .as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case(distro))
            {
                return Err(SetupError::WslFailure(format!(
                    "injected remove failure for '{distro}'"
                )));
            }
            self.configured_ports.lock().expect("lock").remove(distro);
            Ok(())
        }

        fn check_distro_proxy(&self, distro: &str, port: u16) -> Result<bool, SetupError> {
            Ok(self.configured_ports.lock().expect("lock").get(distro) == Some(&port))
        }

        fn shutdown_wsl(&self) -> Result<(), SetupError> {
            self.shutdowns.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct MockProbe(std::sync::Arc<AtomicBool>);
    impl LoopbackProbe for MockProbe {
        fn is_listening(&self, _port: u16) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct DummyPac;
    impl PacResolver for DummyPac {
        fn resolve(&self, _url: &str, _force: bool) -> Result<PacResolution, PacError> {
            Ok(PacResolution {
                hops: vec![ProxyHop::Direct],
                source: PacSource::NoProxyConfigured,
            })
        }

        fn describe_config(&self) -> Result<IeProxySnapshot, PacError> {
            Ok(IeProxySnapshot {
                auto_detect: false,
                auto_config_url: None,
                static_proxy: None,
                static_bypass: None,
            })
        }
    }

    struct DummyDns;
    impl CnameResolver for DummyDns {
        fn resolve_cname_step(&self, _host: &str) -> Result<Option<String>, DnsError> {
            Ok(None)
        }
    }

    struct DummySession;
    impl AuthSession for DummySession {
        fn next_token(&mut self, _challenge: Option<&[u8]>) -> Result<AuthStep, AuthError> {
            Ok(AuthStep {
                token: SecretBytes::new(vec![0x60, 0x04, 0x00, 0x00]),
                continue_needed: false,
            })
        }
    }

    struct DummyAuth;
    impl KerberosAuth for DummyAuth {
        fn begin_session(
            &self,
            _spn: &str,
            _package: AuthPackage,
        ) -> Result<Box<dyn AuthSession>, AuthError> {
            Ok(Box::new(DummySession))
        }
    }

    struct TempTestDir(PathBuf);
    impl TempTestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "pacgate-setup-{label}-{}-{n}-{ts}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }
    }
    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_ctx(root: &std::path::Path) -> SetupContext {
        let src_dir = root.join("download");
        fs::create_dir_all(&src_dir).expect("mkdir download");
        let src_exe = src_dir.join("pacgate.exe");
        fs::write(&src_exe, b"MZ-MOCK-PACGATE-V1").expect("write mock exe");

        let profile = root.join("profile");
        fs::create_dir_all(&profile).expect("mkdir profile");

        SetupContext {
            current_exe: src_exe,
            default_install_dir: root.join("localappdata").join("Programs").join("pacgate"),
            state_dir: root.join("localappdata").join("pacgate"),
            user_profile_dir: profile,
            task_user_id: r"CORP\dev".to_owned(),
            enforce_windows_paths: false,
            task_exe_path_override: Some(
                r"C:\Users\dev\AppData\Local\Programs\pacgate\pacgate.exe".to_owned(),
            ),
            is_interactive: false,
        }
    }

    #[test]
    fn dry_run_makes_zero_mutations_and_returns_success() {
        let tmp = TempTestDir::new("dryrun");
        let ctx = make_ctx(&tmp.0);
        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);
        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");

        let opts = InstallCliOptions {
            dry_run: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();
        let code = run_install(
            &opts, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac, DummyDns,
            &DummyAuth, &mut stdin, &mut out,
        )
        .expect("dry run");
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(!ctx.default_install_dir.exists());
        assert!(!ctx.manifest_path().exists());
        assert!(!ctx.wslconfig_path().exists());
        assert_eq!(env.broadcasts.load(Ordering::SeqCst), 0);
        assert_eq!(
            sched.query_task(&ctx.task_name()).expect("query"),
            TaskState::NotInstalled
        );
        assert!(wsl.configured_ports.lock().expect("lock").is_empty());
    }

    #[test]
    fn full_install_upgrade_status_and_reversible_uninstall_restore_original_state() {
        let tmp = TempTestDir::new("lifecycle");
        let ctx = make_ctx(&tmp.0);

        // Pre-existing user state: REG_EXPAND_SZ Path, REG_EXPAND_SZ HTTP_PROXY & NO_PROXY, and custom .wslconfig.
        let env = MockEnv::new(true);
        env.seed("Path", r"%USERPROFILE%\bin", EnvValueKind::ExpandSz);
        env.seed(
            "HTTP_PROXY",
            "http://%PROXY_HOST%:8080",
            EnvValueKind::ExpandSz,
        );
        env.seed("NO_PROXY", "%CORP_BYPASS%", EnvValueKind::ExpandSz);
        let original_wslconfig = "[wsl2]\nmemory=12GB\nnetworkingMode=nat\nautoProxy=true\n";
        fs::write(ctx.wslconfig_path(), original_wslconfig).expect("write .wslconfig");

        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(std::sync::Arc::clone(&listening));

        // 1. Fresh install on default port 3128.
        let resolved_v1 = resolve_policy(None, CliOverrides::default()).expect("policy");
        let opts_v1 = InstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();
        let rc = run_install(
            &opts_v1,
            &resolved_v1,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin,
            &mut out,
        )
        .expect("fresh install");
        assert_eq!(rc, ExitCode::SUCCESS);

        // Verify binary copied, REG_EXPAND_SZ preserved on Path, proxy vars set, .wslconfig backed up & updated.
        let installed_bin = ctx.default_install_dir.join("pacgate.exe");
        assert_eq!(
            fs::read(&installed_bin).expect("read installed"),
            b"MZ-MOCK-PACGATE-V1"
        );
        let path_after = env.get("Path").expect("Path present");
        assert_eq!(path_after.kind, EnvValueKind::ExpandSz);
        assert!(path_after.value.contains(r"%USERPROFILE%\bin"));
        assert!(
            path_after
                .value
                .contains(ctx.default_install_dir.to_str().expect("utf8"))
        );
        assert_eq!(
            env.get("HTTP_PROXY").expect("HTTP_PROXY").value,
            "http://127.0.0.1:3128"
        );
        assert_eq!(
            env.get("NO_PROXY").expect("NO_PROXY").value,
            "%CORP_BYPASS%,localhost,127.0.0.1,::1"
        );
        assert!(ctx.wslconfig_backup_path().is_file());
        let wsl_after = fs::read_to_string(ctx.wslconfig_path()).expect("read .wslconfig");
        assert!(wsl_after.contains("networkingMode=consomme"));
        assert!(wsl_after.contains("autoProxy=false"));
        assert!(wsl_after.contains("memory=12GB"));
        assert_eq!(
            wsl.configured_ports
                .lock()
                .expect("lock")
                .get("Ubuntu-26.04"),
            Some(&3128)
        );
        assert!(
            !wsl.configured_ports
                .lock()
                .expect("lock")
                .contains_key("docker-desktop")
        );

        // Status reports healthy.
        let mut st_out = Vec::new();
        let st_rc = run_status(
            &resolved_v1,
            None,
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &mut st_out,
        )
        .expect("status");
        assert_eq!(st_rc, ExitCode::SUCCESS);

        // 2. Upgrade in-place with new binary bytes & HKLM-mandated port 3129!
        fs::write(&ctx.current_exe, b"MZ-MOCK-PACGATE-V2").expect("write v2 exe");
        let hklm = HklmPolicyOverrides {
            listen_port: Some(3129),
            ..HklmPolicyOverrides::default()
        };
        let resolved_v2 = resolve_policy(Some(hklm), CliOverrides::default()).expect("hklm port");
        assert_eq!(resolved_v2.config.port, 3129);
        out.clear();
        let rc2 = run_install(
            &opts_v1,
            &resolved_v2,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin,
            &mut out,
        )
        .expect("upgrade");
        assert_eq!(rc2, ExitCode::SUCCESS);
        assert_eq!(
            fs::read(&installed_bin).expect("read v2"),
            b"MZ-MOCK-PACGATE-V2"
        );
        assert_eq!(
            env.get("HTTP_PROXY").expect("HTTP_PROXY").value,
            "http://127.0.0.1:3129"
        );
        assert_eq!(
            wsl.configured_ports
                .lock()
                .expect("lock")
                .get("Ubuntu-26.04"),
            Some(&3129)
        );
        assert!(
            sched
                .last_xml
                .lock()
                .expect("lock")
                .as_deref()
                .expect("xml")
                .contains("--port 3129")
        );

        // 3. Uninstall must revert to the ORIGINAL pre-pacgate baseline AND original REG_EXPAND_SZ kinds!
        let uninst_opts = UninstallCliOptions {
            yes: true,
            restart_wsl: true,
            ..UninstallCliOptions::default()
        };
        out.clear();
        let u_rc = run_uninstall(
            &uninst_opts,
            3128,
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &mut stdin,
            &mut out,
        )
        .expect("uninstall");
        assert_eq!(u_rc, ExitCode::SUCCESS);
        assert!(!installed_bin.exists());
        assert!(!ctx.manifest_path().exists());
        assert_eq!(
            sched.query_task(&ctx.task_name()).expect("query"),
            TaskState::NotInstalled
        );
        let reverted_http = env.get("HTTP_PROXY").expect("orig HTTP_PROXY restored");
        assert_eq!(reverted_http.value, "http://%PROXY_HOST%:8080");
        assert_eq!(reverted_http.kind, EnvValueKind::ExpandSz);
        assert_eq!(env.get("HTTPS_PROXY"), None);
        let reverted_no = env.get("NO_PROXY").expect("orig NO_PROXY");
        assert_eq!(reverted_no.value, "%CORP_BYPASS%");
        assert_eq!(reverted_no.kind, EnvValueKind::ExpandSz);
        let reverted_path = env.get("Path").expect("reverted Path");
        assert_eq!(reverted_path.kind, EnvValueKind::ExpandSz);
        assert_eq!(reverted_path.value, r"%USERPROFILE%\bin");
        let reverted_wsl = fs::read_to_string(ctx.wslconfig_path()).expect("reverted .wslconfig");
        assert!(reverted_wsl.contains("networkingMode=nat"));
        assert!(reverted_wsl.contains("autoProxy=true"));
        assert!(reverted_wsl.contains("memory=12GB"));
        assert!(!reverted_wsl.contains("dnsTunneling"));
        assert!(wsl.configured_ports.lock().expect("lock").is_empty());
        assert_eq!(wsl.shutdowns.load(Ordering::SeqCst), 1);

        // Status after uninstall reports unhealthy (FAILURE).
        st_out.clear();
        let st_after = run_status(
            &resolved_v2,
            None,
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &mut st_out,
        )
        .expect("status");
        assert_eq!(st_after, ExitCode::FAILURE);
    }

    #[test]
    fn enforces_windows_path_validation_and_stop_only_uninstall() {
        let tmp = TempTestDir::new("winpath");
        let mut ctx = make_ctx(&tmp.0);
        ctx.enforce_windows_paths = true;
        ctx.task_exe_path_override = None;

        let env = MockEnv::new(false);
        let listening = std::sync::Arc::new(AtomicBool::new(true));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(std::sync::Arc::clone(&listening));
        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");

        let bad_opts = InstallCliOptions {
            install_dir: Some(PathBuf::from(r"\\attacker\share\pacgate")),
            yes: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();
        let err = run_install(
            &bad_opts, &resolved, "windows", &ctx, &env, &sched, &wsl, &probe, &DummyPac, DummyDns,
            &DummyAuth, &mut stdin, &mut out,
        )
        .expect_err("UNC path must be rejected");
        assert!(matches!(err, SetupError::InvalidInstallDir(_)));

        // --stop-only stops a running task without removing anything else.
        sched.start_task(&ctx.task_name()).expect("seed running");
        let stop_opts = UninstallCliOptions {
            stop_only: true,
            yes: true,
            ..UninstallCliOptions::default()
        };
        let rc = run_uninstall(
            &stop_opts,
            resolved.config.port,
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &mut stdin,
            &mut out,
        )
        .expect("stop-only");
        assert_eq!(rc, ExitCode::SUCCESS);
        assert_eq!(
            sched.query_task(&ctx.task_name()).expect("q"),
            TaskState::Ready
        );
        assert!(!listening.load(Ordering::SeqCst));
    }

    #[test]
    fn parses_localized_schtasks_csv_and_utf16le_wsl_output() {
        assert_eq!(
            parse_schtasks_query_csv("\"\\pacgate\",\"N/A\",\"Running\"\r\n"),
            TaskState::Running
        );
        assert_eq!(
            parse_schtasks_query_csv("\"\\pacgate\",\"N/A\",\"En cours d'exécution\"\r\n"),
            TaskState::Running
        );
        assert_eq!(
            parse_schtasks_query_csv("\"\\pacgate\",\"N/A\",\"Prêt\"\r\n"),
            TaskState::Ready
        );
        assert_eq!(
            parse_schtasks_query_csv("\"\\pacgate\",\"N/A\",\"Désactivé\"\r\n"),
            TaskState::Disabled
        );
        assert_eq!(parse_schtasks_query_csv(""), TaskState::NotInstalled);

        // UTF-16LE with BOM and without BOM + UTF-8.
        let sample = "* Ubuntu-26.04 Running 2\r\n";
        let mut utf16_bom = vec![0xFFu8, 0xFE];
        for unit in sample.encode_utf16() {
            utf16_bom.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(decode_wsl_output(&utf16_bom), sample);
        assert_eq!(decode_wsl_output(&utf16_bom[2..]), sample);
        assert_eq!(decode_wsl_output(sample.as_bytes()), sample);
    }

    #[test]
    fn interactive_prompt_shuts_down_wsl_only_on_yes_and_no_wsl_opt_out_works() {
        let tmp = TempTestDir::new("prompt");
        let mut ctx = make_ctx(&tmp.0);
        ctx.is_interactive = true;

        let env = MockEnv::new(false);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);
        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");

        // --no-wsl leaves WSL completely untouched.
        let opts_no_wsl = InstallCliOptions {
            no_wsl: true,
            no_env: true,
            no_path: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(b"y\n".to_vec());
        let mut out = Vec::new();
        let rc_no_wsl = run_install(
            &opts_no_wsl,
            &resolved,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin,
            &mut out,
        )
        .expect("no-wsl install");
        assert_eq!(rc_no_wsl, ExitCode::SUCCESS);
        assert!(!ctx.wslconfig_path().exists());
        assert_eq!(wsl.shutdowns.load(Ordering::SeqCst), 0);

        // Interactive install answering "y" triggers wsl --shutdown.
        let opts_wsl = InstallCliOptions {
            wsl_distro: WslDistroTarget::All,
            wsl_networking_mode: WslNetworkingChoice::Mirrored,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin_yes = Cursor::new(b"y\n".to_vec());
        let rc_wsl = run_install(
            &opts_wsl,
            &resolved,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin_yes,
            &mut out,
        )
        .expect("interactive wsl install");
        assert_eq!(rc_wsl, ExitCode::SUCCESS);
        assert_eq!(wsl.shutdowns.load(Ordering::SeqCst), 1);

        // Explicit --wsl-distro fails cleanly when WSL2 is unavailable.
        let no_wsl = MockWsl {
            available: false,
            ..MockWsl::with_ubuntu()
        };
        let opts_named = InstallCliOptions {
            wsl_distro: WslDistroTarget::Named("Ubuntu-26.04".to_owned()),
            yes: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin_empty = Cursor::new(Vec::new());
        let err = run_install(
            &opts_named,
            &resolved,
            "test-os",
            &ctx,
            &env,
            &sched,
            &no_wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin_empty,
            &mut out,
        )
        .expect_err("explicit --wsl-distro without WSL must error");
        assert!(matches!(err, SetupError::WslFailure(_)));
    }

    #[test]
    fn strips_local_verbatim_drive_prefix_but_preserves_unc_for_rejection() {
        use super::strip_windows_verbatim_drive_prefix;
        use pacgate_core::setup::task_xml::validate_windows_exe_path;

        let local = strip_windows_verbatim_drive_prefix(r"\\?\C:\Users\dev\pacgate.exe");
        assert_eq!(local, r"C:\Users\dev\pacgate.exe");
        assert!(validate_windows_exe_path(local).is_ok());

        let unc = strip_windows_verbatim_drive_prefix(r"\\?\UNC\server\share\pacgate.exe");
        assert_eq!(unc, r"\\?\UNC\server\share\pacgate.exe");
        assert!(validate_windows_exe_path(unc).is_err());
    }

    #[test]
    fn mid_install_wsl_failure_checkpoints_recovery_manifest_for_clean_uninstall_and_retry() {
        let tmp = TempTestDir::new("midfail");
        let ctx = make_ctx(&tmp.0);

        let env = MockEnv::new(true);
        env.seed("Path", r"%USERPROFILE%\bin", EnvValueKind::ExpandSz);
        env.seed(
            "HTTP_PROXY",
            "http://%OLD_PROXY%:8080",
            EnvValueKind::ExpandSz,
        );
        let original_wsl = "[wsl2]\nnetworkingMode=nat\nautoProxy=true\n";
        fs::write(ctx.wslconfig_path(), original_wsl).expect("write .wslconfig");

        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        *wsl.fail_apply_for.lock().expect("lock") = Some("Ubuntu-26.04".to_owned());
        let probe = MockProbe(listening);

        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");
        let opts = InstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();

        // First install fails mid-way inside `wsl.apply_distro_proxy`.
        let err = run_install(
            &opts, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac, DummyDns,
            &DummyAuth, &mut stdin, &mut out,
        )
        .expect_err("injected WSL failure must error");
        assert!(matches!(err, SetupError::WslFailure(_)));
        assert!(
            ctx.manifest_path().is_file(),
            "recovery manifest must already be persisted before mutations"
        );

        // Retrying after clearing the failure must NOT overwrite the pre-pacgate baseline!
        *wsl.fail_apply_for.lock().expect("lock") = None;
        let rc_retry = run_install(
            &opts, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac, DummyDns,
            &DummyAuth, &mut stdin, &mut out,
        )
        .expect("retry install");
        assert_eq!(rc_retry, ExitCode::SUCCESS);

        // Uninstalling must restore the exact original pre-pacgate baseline (before the failed attempt).
        let uninst = UninstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            ..UninstallCliOptions::default()
        };
        let u_rc = run_uninstall(
            &uninst,
            resolved.config.port,
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &mut stdin,
            &mut out,
        )
        .expect("uninstall after retry");
        assert_eq!(u_rc, ExitCode::SUCCESS);

        let restored_http = env.get("HTTP_PROXY").expect("original HTTP_PROXY restored");
        assert_eq!(restored_http.value, "http://%OLD_PROXY%:8080");
        assert_eq!(restored_http.kind, EnvValueKind::ExpandSz);
        assert_eq!(env.get("Path").expect("Path").value, r"%USERPROFILE%\bin");
        let restored_wsl = fs::read_to_string(ctx.wslconfig_path()).expect("read .wslconfig");
        assert!(restored_wsl.contains("networkingMode=nat"));
        assert!(restored_wsl.contains("autoProxy=true"));
    }

    #[test]
    fn status_defaults_to_installed_manifest_port_and_detects_hklm_port_drift() {
        let tmp = TempTestDir::new("statusport");
        let ctx = make_ctx(&tmp.0);
        let env = MockEnv::new(false);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);

        // Install on custom non-default port 8118 without HKLM overrides.
        let resolved_install = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(8118),
                ..CliOverrides::default()
            },
        )
        .expect("policy 8118");
        let opts = InstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();
        assert_eq!(
            run_install(
                &opts,
                &resolved_install,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("install 8118"),
            ExitCode::SUCCESS
        );

        // Plain `pacgate status` (no --port, no HKLM lock) uses manifest port 8118 -> healthy.
        let resolved_default = resolve_policy(None, CliOverrides::default()).expect("default");
        let mut st_out = Vec::new();
        assert_eq!(
            run_status(
                &resolved_default,
                None,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &mut st_out,
            )
            .expect("status default"),
            ExitCode::SUCCESS
        );

        // Explicit `pacgate status --port 3128` detects mismatch -> FAILURE.
        st_out.clear();
        assert_eq!(
            run_status(
                &resolved_default,
                Some(3128),
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &mut st_out,
            )
            .expect("status explicit mismatch"),
            ExitCode::FAILURE
        );

        // HKLM policy locking ListenPort = 3129 detects drift -> FAILURE.
        let resolved_hklm = resolve_policy(
            Some(HklmPolicyOverrides {
                listen_port: Some(3129),
                ..HklmPolicyOverrides::default()
            }),
            CliOverrides::default(),
        )
        .expect("hklm 3129");
        st_out.clear();
        assert_eq!(
            run_status(
                &resolved_hklm,
                None,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &mut st_out,
            )
            .expect("status hklm drift"),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn port_change_migrates_all_previously_managed_wsl_distros() {
        let tmp = TempTestDir::new("migratewsl");
        let ctx = make_ctx(&tmp.0);
        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl {
            available: true,
            distros: vec![
                WslDistroInfo {
                    name: "Ubuntu-26.04".to_owned(),
                    is_default: true,
                    version: 2,
                },
                WslDistroInfo {
                    name: "Debian".to_owned(),
                    is_default: false,
                    version: 2,
                },
                WslDistroInfo {
                    name: "docker-desktop".to_owned(),
                    is_default: false,
                    version: 2,
                },
            ],
            configured_ports: Mutex::new(HashMap::new()),
            fail_apply_for: Mutex::new(None),
            fail_remove_for: Mutex::new(None),
            shutdowns: AtomicUsize::new(0),
        };
        let probe = MockProbe(listening);

        // Initial install configures ALL user distros on port 3128.
        let resolved_3128 = resolve_policy(None, CliOverrides::default()).expect("3128");
        let opts_all = InstallCliOptions {
            wsl_distro: WslDistroTarget::All,
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();
        assert_eq!(
            run_install(
                &opts_all,
                &resolved_3128,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("install all 3128"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            wsl.configured_ports
                .lock()
                .expect("lock")
                .get("Ubuntu-26.04"),
            Some(&3128)
        );
        assert_eq!(
            wsl.configured_ports.lock().expect("lock").get("Debian"),
            Some(&3128)
        );

        // Later install changes port to 3129 WITHOUT passing `--wsl-distro all`:
        // BOTH previously managed distros must be migrated to 3129!
        let resolved_3129 = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(3129),
                ..CliOverrides::default()
            },
        )
        .expect("3129");
        let opts_default_only = InstallCliOptions {
            wsl_distro: WslDistroTarget::DefaultOnly,
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        assert_eq!(
            run_install(
                &opts_default_only,
                &resolved_3129,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("migrate port 3129"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            wsl.configured_ports
                .lock()
                .expect("lock")
                .get("Ubuntu-26.04"),
            Some(&3129)
        );
        assert_eq!(
            wsl.configured_ports.lock().expect("lock").get("Debian"),
            Some(&3129)
        );

        // Plain status checks manifest port 3129 across both distros -> healthy.
        let mut st_out = Vec::new();
        assert_eq!(
            run_status(
                &resolved_3128,
                None,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &mut st_out,
            )
            .expect("status after migration"),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn interrupted_port_upgrade_in_env_retains_both_ports_for_clean_uninstall() {
        let tmp = TempTestDir::new("dualport");
        let ctx = make_ctx(&tmp.0);
        let env = MockEnv::new(false);
        env.seed(
            "HTTPS_PROXY",
            "http://%OLD_HTTPS%:8080",
            EnvValueKind::ExpandSz,
        );
        env.seed("NO_PROXY", "%USERDNSDOMAIN%", EnvValueKind::ExpandSz);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl {
            available: false,
            ..MockWsl::with_ubuntu()
        };
        let probe = MockProbe(listening);

        let opts = InstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let resolved_3128 = resolve_policy(None, CliOverrides::default()).expect("3128");
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();
        assert_eq!(
            run_install(
                &opts,
                &resolved_3128,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("initial 3128"),
            ExitCode::SUCCESS
        );
        // Merged NO_PROXY must preserve REG_EXPAND_SZ while installed so %USERDNSDOMAIN% expands.
        let installed_no_proxy = env.get("NO_PROXY").expect("NO_PROXY installed");
        assert_eq!(installed_no_proxy.kind, EnvValueKind::ExpandSz);
        assert!(installed_no_proxy.value.contains("%USERDNSDOMAIN%"));
        assert!(installed_no_proxy.value.contains("127.0.0.1"));

        // Inject failure on HTTPS_PROXY during port upgrade 3128 -> 8118 so HTTP_PROXY is 8118
        // while HTTPS_PROXY remains 3128.
        *env.fail_set_for.lock().expect("lock") = Some("HTTPS_PROXY".to_owned());
        let resolved_8118 = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(8118),
                ..CliOverrides::default()
            },
        )
        .expect("8118");
        let err = run_install(
            &opts,
            &resolved_8118,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin,
            &mut out,
        )
        .expect_err("injected HTTPS_PROXY failure");
        assert!(matches!(err, SetupError::EnvStoreFailure(_)));
        assert_eq!(
            env.get("HTTP_PROXY").expect("HTTP_PROXY").value,
            "http://127.0.0.1:8118"
        );
        assert_eq!(
            env.get("HTTPS_PROXY").expect("HTTPS_PROXY").value,
            "http://127.0.0.1:3128"
        );

        // Retry with a THIRD port (9000) and inject failure on HTTP_PROXY:
        // HTTP_PROXY remains 8118, HTTPS_PROXY remains 3128, and all three ports are tracked.
        *env.fail_set_for.lock().expect("lock") = Some("HTTP_PROXY".to_owned());
        let resolved_9000 = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(9000),
                ..CliOverrides::default()
            },
        )
        .expect("9000");
        let err2 = run_install(
            &opts,
            &resolved_9000,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin,
            &mut out,
        )
        .expect_err("injected HTTP_PROXY failure on third port");
        assert!(matches!(err2, SetupError::EnvStoreFailure(_)));
        assert_eq!(
            env.get("HTTP_PROXY").expect("HTTP_PROXY").value,
            "http://127.0.0.1:8118"
        );
        assert_eq!(
            env.get("HTTPS_PROXY").expect("HTTPS_PROXY").value,
            "http://127.0.0.1:3128"
        );

        // Clear fault and uninstall: BOTH 8118 and 3128 values and NO_PROXY ExpandSz must revert cleanly!
        *env.fail_set_for.lock().expect("lock") = None;
        let uninst = UninstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            ..UninstallCliOptions::default()
        };
        assert_eq!(
            run_uninstall(
                &uninst, 3128, &ctx, &env, &sched, &wsl, &probe, &mut stdin, &mut out,
            )
            .expect("uninstall interrupted upgrade"),
            ExitCode::SUCCESS
        );
        assert_eq!(env.get("HTTP_PROXY"), None);
        let restored_https = env.get("HTTPS_PROXY").expect("HTTPS_PROXY restored");
        assert_eq!(restored_https.value, "http://%OLD_HTTPS%:8080");
        assert_eq!(restored_https.kind, EnvValueKind::ExpandSz);
        let restored_no_proxy = env.get("NO_PROXY").expect("NO_PROXY restored");
        assert_eq!(restored_no_proxy.value, "%USERDNSDOMAIN%");
        assert_eq!(restored_no_proxy.kind, EnvValueKind::ExpandSz);
    }

    #[test]
    fn failed_wsl_cleanup_on_uninstall_preserves_manifest_and_succeeds_on_retry() {
        let tmp = TempTestDir::new("wslcleanfail");
        let ctx = make_ctx(&tmp.0);
        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl {
            available: true,
            distros: vec![
                WslDistroInfo {
                    name: "Ubuntu-26.04".to_owned(),
                    is_default: true,
                    version: 2,
                },
                WslDistroInfo {
                    name: "Debian".to_owned(),
                    is_default: false,
                    version: 2,
                },
            ],
            configured_ports: Mutex::new(HashMap::new()),
            fail_apply_for: Mutex::new(None),
            fail_remove_for: Mutex::new(None),
            shutdowns: AtomicUsize::new(0),
        };
        let probe = MockProbe(listening);

        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");
        let opts = InstallCliOptions {
            wsl_distro: WslDistroTarget::All,
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();
        assert_eq!(
            run_install(
                &opts, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac, DummyDns,
                &DummyAuth, &mut stdin, &mut out,
            )
            .expect("install"),
            ExitCode::SUCCESS
        );

        // Inject failure removing Debian proxy config on uninstall.
        *wsl.fail_remove_for.lock().expect("lock") = Some("Debian".to_owned());
        let uninst = UninstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            ..UninstallCliOptions::default()
        };
        let err = run_uninstall(
            &uninst,
            resolved.config.port,
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &mut stdin,
            &mut out,
        )
        .expect_err("failed WSL cleanup must return error and preserve manifest");
        assert!(matches!(err, SetupError::WslFailure(_)));
        assert!(ctx.manifest_path().is_file());
        assert!(
            !wsl.configured_ports
                .lock()
                .expect("lock")
                .contains_key("Ubuntu-26.04")
        );
        assert!(
            wsl.configured_ports
                .lock()
                .expect("lock")
                .contains_key("Debian")
        );
        assert_eq!(env.get("HTTP_PROXY"), None);

        // Clear fault and retry uninstall: Debian is cleaned, manifest & binary removed!
        *wsl.fail_remove_for.lock().expect("lock") = None;
        assert_eq!(
            run_uninstall(
                &uninst,
                resolved.config.port,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &mut stdin,
                &mut out,
            )
            .expect("retry uninstall"),
            ExitCode::SUCCESS
        );
        assert!(wsl.configured_ports.lock().expect("lock").is_empty());
        assert!(!ctx.manifest_path().is_file());
        assert!(!ctx.default_install_dir.join("pacgate.exe").exists());
    }

    #[test]
    fn unavailable_wsl_on_uninstall_retains_recovery_manifest_and_recovers() {
        let tmp = TempTestDir::new("wslunavail");
        let ctx = make_ctx(&tmp.0);
        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let mut wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);

        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");
        let opts = InstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();
        assert_eq!(
            run_install(
                &opts, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac, DummyDns,
                &DummyAuth, &mut stdin, &mut out,
            )
            .expect("install"),
            ExitCode::SUCCESS
        );
        assert!(
            wsl.configured_ports
                .lock()
                .expect("lock")
                .contains_key("Ubuntu-26.04")
        );

        // Simulate WSL temporarily unavailable during uninstall: manifest & binary must stay.
        wsl.available = false;
        let uninst = UninstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            ..UninstallCliOptions::default()
        };
        let err = run_uninstall(
            &uninst,
            resolved.config.port,
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &mut stdin,
            &mut out,
        )
        .expect_err("unavailable WSL with managed distros must preserve manifest");
        assert!(matches!(err, SetupError::WslFailure(_)));
        assert!(ctx.manifest_path().is_file());
        assert!(ctx.default_install_dir.join("pacgate.exe").is_file());
        assert_eq!(env.get("HTTP_PROXY"), None);

        // When WSL becomes available again, retry cleans the distro, manifest, and binary.
        wsl.available = true;
        assert_eq!(
            run_uninstall(
                &uninst,
                resolved.config.port,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &mut stdin,
                &mut out,
            )
            .expect("retry uninstall after WSL returns"),
            ExitCode::SUCCESS
        );
        assert!(wsl.configured_ports.lock().expect("lock").is_empty());
        assert!(!ctx.manifest_path().is_file());
        assert!(!ctx.default_install_dir.join("pacgate.exe").exists());
    }

    #[test]
    fn in_place_install_rejects_non_pacgate_executable_name_before_mutations() {
        let tmp = TempTestDir::new("inplace_name");
        let mut ctx = make_ctx(&tmp.0);
        let release_artifact = ctx
            .current_exe
            .parent()
            .expect("parent")
            .join("pacgate-x86_64-pc-windows-msvc.exe");
        fs::write(&release_artifact, b"MZ-RELEASE-ARTIFACT").expect("write artifact");
        ctx.current_exe = release_artifact;

        let env = MockEnv::new(false);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl {
            available: false,
            ..MockWsl::with_ubuntu()
        };
        let probe = MockProbe(listening);
        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();

        // --in-place on the unrenamed release artifact must fail before any host mutation.
        let in_place_opts = InstallCliOptions {
            in_place: true,
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let err = run_install(
            &in_place_opts,
            &resolved,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin,
            &mut out,
        )
        .expect_err("non-pacgate stem must be rejected for --in-place");
        assert!(matches!(err, SetupError::InvalidExecutablePath(_)));
        assert!(!ctx.manifest_path().exists());
        assert_eq!(env.get("HTTP_PROXY"), None);
        assert_eq!(
            sched.query_task(&ctx.task_name()).expect("q"),
            TaskState::NotInstalled
        );

        // Omitting --in-place copies the release artifact to pacgate.exe and uninstalls cleanly.
        let copy_opts = InstallCliOptions {
            in_place: false,
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        assert_eq!(
            run_install(
                &copy_opts, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac,
                DummyDns, &DummyAuth, &mut stdin, &mut out,
            )
            .expect("copy install from release artifact"),
            ExitCode::SUCCESS
        );
        assert!(ctx.default_install_dir.join("pacgate.exe").is_file());

        let uninst = UninstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            ..UninstallCliOptions::default()
        };
        assert_eq!(
            run_uninstall(
                &uninst,
                resolved.config.port,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &mut stdin,
                &mut out,
            )
            .expect("clean uninstall"),
            ExitCode::SUCCESS
        );
        assert!(!ctx.default_install_dir.join("pacgate.exe").exists());
        assert!(!ctx.manifest_path().exists());
    }

    #[test]
    fn failed_path_migration_retains_previous_directory_for_uninstall_and_retry() {
        let tmp = TempTestDir::new("pathmove");
        let ctx = make_ctx(&tmp.0);
        let dir_a = tmp.0.join("dir_a");
        let dir_b = tmp.0.join("dir_b");
        let env = MockEnv::new(false);
        env.seed("Path", r"%USERPROFILE%\bin", EnvValueKind::ExpandSz);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl {
            available: false,
            ..MockWsl::with_ubuntu()
        };
        let probe = MockProbe(listening);
        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();

        // 1. Initial install into dir_a.
        let opts_a = InstallCliOptions {
            install_dir: Some(dir_a.clone()),
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        assert_eq!(
            run_install(
                &opts_a, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac,
                DummyDns, &DummyAuth, &mut stdin, &mut out,
            )
            .expect("install dir_a"),
            ExitCode::SUCCESS
        );
        let dir_a_str = dir_a.to_string_lossy().to_string();
        let dir_b_str = dir_b.to_string_lossy().to_string();
        assert!(env.get("Path").expect("Path").value.contains(&dir_a_str));

        // 2. Move install dir to dir_b with injected Path write failure: PATH still has dir_a,
        //    and manifest MUST retain dir_a alongside pending dir_b.
        *env.fail_set_for.lock().expect("lock") = Some("Path".to_owned());
        let opts_b = InstallCliOptions {
            install_dir: Some(dir_b.clone()),
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let err = run_install(
            &opts_b, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac, DummyDns,
            &DummyAuth, &mut stdin, &mut out,
        )
        .expect_err("injected Path write failure");
        assert!(matches!(err, SetupError::EnvStoreFailure(_)));
        assert!(env.get("Path").expect("Path").value.contains(&dir_a_str));
        assert!(!env.get("Path").expect("Path").value.contains(&dir_b_str));

        // 3. Simulate crash where A -> B PATH write had ALREADY succeeded before the post-write
        //    manifest checkpoint (manifest still has path_added_dir=A, pending=[B], while PATH has B),
        //    and the user retries into dir_c which fails on Path write: B MUST still be tracked!
        env.seed(
            "Path",
            &format!(r"%USERPROFILE%\bin;{dir_b_str}"),
            EnvValueKind::ExpandSz,
        );
        let dir_c = tmp.0.join("dir_c");
        let opts_c = InstallCliOptions {
            install_dir: Some(dir_c),
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let err_c = run_install(
            &opts_c, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac, DummyDns,
            &DummyAuth, &mut stdin, &mut out,
        )
        .expect_err("injected Path write failure on third dir");
        assert!(matches!(err_c, SetupError::EnvStoreFailure(_)));
        assert!(env.get("Path").expect("Path").value.contains(&dir_b_str));

        // 4. Clear fault and uninstall: dir_b MUST be cleanly removed from PATH!
        *env.fail_set_for.lock().expect("lock") = None;
        let uninst = UninstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            ..UninstallCliOptions::default()
        };
        assert_eq!(
            run_uninstall(
                &uninst,
                resolved.config.port,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &mut stdin,
                &mut out,
            )
            .expect("uninstall after chained failed path migrations"),
            ExitCode::SUCCESS
        );
        assert_eq!(env.get("Path").expect("Path").value, r"%USERPROFILE%\bin");
    }

    #[test]
    fn occupied_port_is_rejected_before_mutating_host_state() {
        struct AlwaysOccupiedProbe;
        impl LoopbackProbe for AlwaysOccupiedProbe {
            fn is_listening(&self, _port: u16) -> bool {
                true
            }
        }

        let tmp = TempTestDir::new("portbusy");
        let ctx = make_ctx(&tmp.0);
        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(listening);
        let wsl = MockWsl::with_ubuntu();
        let resolved = resolve_policy(None, CliOverrides::default()).expect("policy");
        let opts = InstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();

        let err = run_install(
            &opts,
            &resolved,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &AlwaysOccupiedProbe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin,
            &mut out,
        )
        .expect_err("occupied port must be rejected");
        assert_eq!(err, SetupError::PortInUse(3128));
        assert!(!ctx.default_install_dir.join("pacgate.exe").exists());
        assert!(!ctx.manifest_path().exists());
        assert_eq!(env.get("HTTP_PROXY"), None);
        assert!(wsl.configured_ports.lock().expect("lock").is_empty());
        assert_eq!(
            sched.query_task(&ctx.task_name()).expect("q"),
            TaskState::NotInstalled
        );
    }

    #[test]
    fn per_user_task_names_isolate_multiple_windows_accounts() {
        use super::task_name_for_user;
        // Case-insensitive equivalence, cross-domain & punctuation disambiguation, safe charset.
        assert_eq!(
            task_name_for_user(r"SOLANO\Larias-Adc"),
            task_name_for_user(r"solano\larias-adc")
        );
        assert_ne!(
            task_name_for_user(r"CORP1\alice"),
            task_name_for_user(r"CORP2\alice")
        );
        assert_ne!(
            task_name_for_user(r"CORP\alice.smith"),
            task_name_for_user(r"CORP\alice_smith")
        );
        for name in [
            task_name_for_user(r"SOLANO\larias-adc"),
            task_name_for_user(r"CORP\alice.smith"),
            task_name_for_user("   "),
        ] {
            assert!(name.starts_with("pacgate-"));
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
            );
        }

        // Two Windows accounts sharing one host Task Scheduler do not overwrite each other.
        struct PerPortProbe {
            occupied: std::sync::Arc<Mutex<std::collections::HashSet<u16>>>,
            started: std::sync::Arc<AtomicBool>,
        }
        impl LoopbackProbe for PerPortProbe {
            fn is_listening(&self, port: u16) -> bool {
                self.started.load(Ordering::SeqCst)
                    || self.occupied.lock().expect("lock").contains(&port)
            }

            fn is_port_available(&self, port: u16) -> bool {
                !self.occupied.lock().expect("lock").contains(&port)
            }
        }

        let tmp_alice = TempTestDir::new("user_alice");
        let tmp_bob = TempTestDir::new("user_bob");
        let mut ctx_alice = make_ctx(&tmp_alice.0);
        ctx_alice.task_user_id = r"CORP\alice".to_owned();
        let mut ctx_bob = make_ctx(&tmp_bob.0);
        ctx_bob.task_user_id = r"CORP\bob".to_owned();
        assert_ne!(ctx_alice.task_name(), ctx_bob.task_name());

        let started = std::sync::Arc::new(AtomicBool::new(false));
        let shared_sched = MockScheduler::new(std::sync::Arc::clone(&started));
        let occupied = std::sync::Arc::new(Mutex::new(std::collections::HashSet::new()));
        let probe = PerPortProbe {
            occupied: std::sync::Arc::clone(&occupied),
            started: std::sync::Arc::clone(&started),
        };
        let env_alice = MockEnv::new(false);
        let env_bob = MockEnv::new(false);
        let wsl = MockWsl {
            available: false,
            ..MockWsl::with_ubuntu()
        };
        let opts = InstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let resolved_alice = resolve_policy(None, CliOverrides::default()).expect("3128");
        let resolved_bob = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(3129),
                ..CliOverrides::default()
            },
        )
        .expect("3129");
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();

        assert_eq!(
            run_install(
                &opts,
                &resolved_alice,
                "test-os",
                &ctx_alice,
                &env_alice,
                &shared_sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("install alice"),
            ExitCode::SUCCESS
        );
        occupied.lock().expect("lock").insert(3128);

        // Bob cannot hijack Alice's occupied port 3128, but succeeds cleanly on port 3129.
        assert_eq!(
            run_install(
                &opts,
                &resolved_alice,
                "test-os",
                &ctx_bob,
                &env_bob,
                &shared_sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect_err("bob must be rejected on alice's occupied port"),
            SetupError::PortInUse(3128)
        );
        assert_eq!(
            run_install(
                &opts,
                &resolved_bob,
                "test-os",
                &ctx_bob,
                &env_bob,
                &shared_sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("install bob"),
            ExitCode::SUCCESS
        );
        occupied.lock().expect("lock").insert(3129);

        assert_eq!(
            shared_sched.query_task(&ctx_alice.task_name()).expect("a"),
            TaskState::Running
        );
        assert_eq!(
            shared_sched.query_task(&ctx_bob.task_name()).expect("b"),
            TaskState::Running
        );

        // Uninstalling Alice deletes only Alice's task; Bob's task remains untouched.
        occupied.lock().expect("lock").remove(&3128);
        started.store(false, Ordering::SeqCst);
        let uninst = UninstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            ..UninstallCliOptions::default()
        };
        assert_eq!(
            run_uninstall(
                &uninst,
                resolved_alice.config.port,
                &ctx_alice,
                &env_alice,
                &shared_sched,
                &wsl,
                &probe,
                &mut stdin,
                &mut out,
            )
            .expect("uninstall alice"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            shared_sched.query_task(&ctx_alice.task_name()).expect("a"),
            TaskState::NotInstalled
        );
        assert_eq!(
            shared_sched.query_task(&ctx_bob.task_name()).expect("b"),
            TaskState::Running
        );
    }

    #[test]
    fn port_upgrade_rejects_unavailable_wsl_before_stopping_listener() {
        let tmp = TempTestDir::new("wsl_unavail_upgrade");
        let ctx = make_ctx(&tmp.0);
        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let mut wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(std::sync::Arc::clone(&listening));

        let resolved_3128 = resolve_policy(None, CliOverrides::default()).expect("3128");
        let opts = InstallCliOptions {
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();
        assert_eq!(
            run_install(
                &opts,
                &resolved_3128,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("initial 3128"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            sched.query_task(&ctx.task_name()).expect("q"),
            TaskState::Running
        );

        // Simulate WSL temporarily unavailable during a port change 3128 -> 8118:
        // must fail BEFORE stopping the running task or updating HTTP_PROXY!
        wsl.available = false;
        let resolved_8118 = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(8118),
                ..CliOverrides::default()
            },
        )
        .expect("8118");
        let err = run_install(
            &opts,
            &resolved_8118,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin,
            &mut out,
        )
        .expect_err("port upgrade while WSL is unavailable must fail");
        assert!(matches!(err, SetupError::WslFailure(_)));
        assert_eq!(
            sched.query_task(&ctx.task_name()).expect("q"),
            TaskState::Running
        );
        assert!(listening.load(Ordering::SeqCst));
        assert_eq!(
            env.get("HTTP_PROXY").expect("HTTP_PROXY").value,
            "http://127.0.0.1:3128"
        );

        // Same-port upgrade (3128 -> 3128) still succeeds when all distros already match 3128.
        assert_eq!(
            run_install(
                &opts,
                &resolved_3128,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("same-port upgrade succeeds while distros already match"),
            ExitCode::SUCCESS
        );

        // Once WSL is back, port upgrade 3128 -> 8118 migrates Ubuntu-26.04 cleanly.
        wsl.available = true;
        assert_eq!(
            run_install(
                &opts,
                &resolved_8118,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("upgrade after WSL returns"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            wsl.configured_ports
                .lock()
                .expect("lock")
                .get("Ubuntu-26.04"),
            Some(&8118)
        );
    }

    #[test]
    fn write_file_atomically_overwrites_existing_file_cleanly() {
        let tmp = TempTestDir::new("atomic_overwrite");
        let target = tmp.0.join("install-state.ini");
        super::write_file_atomically(&target, "schema=1\nport=3128\n").expect("first write");
        assert_eq!(
            fs::read_to_string(&target).expect("read 1"),
            "schema=1\nport=3128\n"
        );
        super::write_file_atomically(&target, "schema=1\nport=8118\n").expect("overwrite");
        assert_eq!(
            fs::read_to_string(&target).expect("read 2"),
            "schema=1\nport=8118\n"
        );
        let entries: Vec<String> = fs::read_dir(&tmp.0)
            .expect("readdir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["install-state.ini".to_owned()]);
    }

    #[test]
    fn start_only_restarts_only_ready_tasks_and_respects_dry_run() {
        let tmp = TempTestDir::new("start_only");
        let ctx = make_ctx(&tmp.0);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let probe = MockProbe(std::sync::Arc::clone(&listening));
        let task_name = ctx.task_name();

        // NotInstalled -> no-op.
        let mut out = Vec::new();
        assert_eq!(
            super::run_start_only(false, 3128, &ctx, &sched, &probe, &mut out).expect("not inst"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            sched.query_task(&task_name).expect("q"),
            TaskState::NotInstalled
        );

        // Ready + dry_run -> does not start.
        sched
            .create_task_from_xml(&task_name, "<Task/>")
            .expect("seed");
        out.clear();
        assert_eq!(
            super::run_start_only(true, 3128, &ctx, &sched, &probe, &mut out).expect("dry run"),
            ExitCode::SUCCESS
        );
        assert_eq!(sched.query_task(&task_name).expect("q"), TaskState::Ready);

        // Ready -> starts task.
        out.clear();
        assert_eq!(
            super::run_start_only(false, 3128, &ctx, &sched, &probe, &mut out).expect("start"),
            ExitCode::SUCCESS
        );
        assert_eq!(sched.query_task(&task_name).expect("q"), TaskState::Running);

        // Disabled -> never started.
        sched
            .tasks
            .lock()
            .expect("lock")
            .insert(task_name.clone(), TaskState::Disabled);
        out.clear();
        assert_eq!(
            super::run_start_only(false, 3128, &ctx, &sched, &probe, &mut out).expect("disabled"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            sched.query_task(&task_name).expect("q"),
            TaskState::Disabled
        );
    }

    #[test]
    fn custom_dir_cli_to_msi_migration_failure_restores_cli_state_and_restarts_daemon() {
        let tmp = TempTestDir::new("msi_cli_rollback");
        let custom_dir = tmp.0.join("Applications");
        let msi_dir = tmp.0.join("Programs").join("pacgate");
        fs::create_dir_all(&msi_dir).expect("mkdir msi");
        let msi_exe = msi_dir.join("pacgate.exe");
        fs::write(&msi_exe, b"MZ-MSI-NEW").expect("write msi exe");

        let mut ctx_cli = make_ctx(&tmp.0);
        let win_custom_exe = r"C:\Users\dev\Applications\pacgate.exe";
        let win_msi_exe = r"C:\Users\dev\AppData\Local\Programs\pacgate\pacgate.exe";
        ctx_cli.task_exe_path_override = Some(win_custom_exe.to_owned());

        let env = MockEnv::new(true);
        env.seed("Path", r"%USERPROFILE%\bin", EnvValueKind::ExpandSz);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);
        let resolved_3128 = resolve_policy(None, CliOverrides::default()).expect("3128");
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();

        // 1. Initial CLI install in custom directory `Applications`.
        let cli_opts = InstallCliOptions {
            install_dir: Some(custom_dir.clone()),
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        assert_eq!(
            run_install(
                &cli_opts,
                &resolved_3128,
                "test-os",
                &ctx_cli,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("initial CLI install"),
            ExitCode::SUCCESS
        );
        let custom_dir_str = custom_dir.to_string_lossy().to_string();
        let msi_dir_str = msi_dir.to_string_lossy().to_string();
        let task_name = ctx_cli.task_name();
        assert!(
            env.get("Path")
                .expect("Path")
                .value
                .contains(&custom_dir_str)
        );
        assert_eq!(sched.query_task(&task_name).expect("q"), TaskState::Running);

        // Simulate real Windows manifest recording the valid Windows path of the custom CLI exe,
        // verifying that rollback renders `prev.installed_exe` (not MSI's path) back into Task XML.
        let mut seeded = super::load_manifest_if_exists(&ctx_cli.manifest_path())
            .expect("read")
            .expect("manifest");
        seeded.installed_exe = win_custom_exe.to_owned();
        super::persist_manifest(&ctx_cli.manifest_path(), &seeded).expect("seed win path");

        // 2. MSI installs into `Programs\pacgate` and runs `install --in-place --rollback-on-failure`
        //    with a port change and a WSL apply failure mid-migration.
        *wsl.fail_apply_for.lock().expect("lock") = Some("Ubuntu-26.04".to_owned());
        let mut ctx_msi = ctx_cli.clone();
        ctx_msi.current_exe = msi_exe.clone();
        ctx_msi.task_exe_path_override = Some(win_msi_exe.to_owned());
        let msi_opts = InstallCliOptions {
            in_place: true,
            rollback_on_failure: true,
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            verbose: true,
            ..InstallCliOptions::default()
        };
        let resolved_8118 = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(8118),
                ..CliOverrides::default()
            },
        )
        .expect("8118");
        let err = run_install(
            &msi_opts,
            &resolved_8118,
            "test-os",
            &ctx_msi,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            &mut stdin,
            &mut out,
        )
        .expect_err("WSL failure must abort MSI migration");
        assert!(matches!(err, SetupError::WslFailure(_)));

        // Original custom CLI installation state must be completely restored and running again!
        let restored_path = env.get("Path").expect("restored Path").value;
        assert!(restored_path.contains(&custom_dir_str));
        assert!(!restored_path.contains(&msi_dir_str));
        assert_eq!(
            env.get("HTTP_PROXY").expect("HTTP_PROXY").value,
            "http://127.0.0.1:3128"
        );
        assert_eq!(
            env.get("HTTPS_PROXY").expect("HTTPS_PROXY").value,
            "http://127.0.0.1:3128"
        );
        let manifest = super::load_manifest_if_exists(&ctx_msi.manifest_path())
            .expect("read")
            .expect("manifest");
        assert_eq!(manifest.installed_exe, win_custom_exe);
        assert_eq!(manifest.port, 3128);
        assert_eq!(
            manifest.path_added_dir.as_deref(),
            Some(custom_dir_str.as_str())
        );
        assert!(manifest.pending_path_added_dirs.is_empty());
        // Because `wsl.fail_apply_for` also failed the rollback restore for `Ubuntu-26.04`,
        // `wsl_configured_port` MUST remain `None` (pending recovery) rather than falsely
        // claiming WSL rolled back cleanly.
        assert_eq!(manifest.wsl_configured_port, None);
        let out_text = String::from_utf8_lossy(&out);
        assert!(out_text.contains("complete=false, host_ok=true, wsl_ok=false"));
        assert!(out_text.contains("could not be restored to the prior port"));
        assert_eq!(sched.query_task(&task_name).expect("q"), TaskState::Running);
        let restored_xml = sched.last_xml.lock().expect("xml").clone().expect("xml");
        assert!(restored_xml.contains(win_custom_exe));
        assert!(!restored_xml.contains(win_msi_exe));
        assert!(!restored_xml.contains("--port 8118"));

        // `pacgate status` must surface the pending WSL port sync as unhealthy until reconciled.
        let mut status_out = Vec::new();
        let status_code = super::run_status_with_ui(
            &resolved_3128,
            None,
            &ctx_cli,
            &env,
            &sched,
            &wsl,
            &probe,
            true,
            UiLang::En,
            &mut status_out,
        )
        .expect("status");
        assert_eq!(status_code, ExitCode::FAILURE);
        assert!(String::from_utf8_lossy(&status_out).contains("WSL2 distro port sync pending"));

        // Once WSL recovers, re-running `pacgate install` on the original port reconciles the
        // managed distro and restores `wsl_configured_port = Some(3128)`.
        *wsl.fail_apply_for.lock().expect("lock") = None;
        assert_eq!(
            run_install(
                &cli_opts,
                &resolved_3128,
                "test-os",
                &ctx_cli,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("reconcile install"),
            ExitCode::SUCCESS
        );
        let reconciled = super::load_manifest_if_exists(&ctx_cli.manifest_path())
            .expect("read")
            .expect("manifest");
        assert_eq!(reconciled.wsl_configured_port, Some(3128));
        status_out.clear();
        assert_eq!(
            run_status(
                &resolved_3128,
                None,
                &ctx_cli,
                &env,
                &sched,
                &wsl,
                &probe,
                &mut status_out,
            )
            .expect("healthy status"),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn same_path_msi_upgrade_failure_restores_state_and_leaves_task_stopped_for_msi_rollback() {
        let tmp = TempTestDir::new("msi_same_path_rollback");
        let mut ctx = make_ctx(&tmp.0);
        let default_exe = ctx.default_install_dir.join("pacgate.exe");
        fs::create_dir_all(&ctx.default_install_dir).expect("mkdir");
        fs::write(&default_exe, b"MZ-V1").expect("write v1");
        ctx.current_exe = default_exe.clone();

        let env = MockEnv::new(false);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);
        let resolved_3128 = resolve_policy(None, CliOverrides::default()).expect("3128");
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();

        let opts = InstallCliOptions {
            in_place: true,
            rollback_on_failure: true,
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        assert_eq!(
            run_install(
                &opts,
                &resolved_3128,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("v1 install"),
            ExitCode::SUCCESS
        );

        // Failed upgrade at the SAME executable path leaves task stopped (Ready) so MSI
        // InstallFiles + RemoveExistingProducts rollback can swap the old binary back cleanly,
        // before RollbackRestartPacgate starts it again.
        *wsl.fail_apply_for.lock().expect("lock") = Some("Ubuntu-26.04".to_owned());
        let resolved_8118 = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(8118),
                ..CliOverrides::default()
            },
        )
        .expect("8118");
        assert!(
            run_install(
                &opts,
                &resolved_8118,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .is_err()
        );
        assert_eq!(
            env.get("HTTP_PROXY").expect("HTTP_PROXY").value,
            "http://127.0.0.1:3128"
        );
        assert_eq!(
            sched.query_task(&ctx.task_name()).expect("q"),
            TaskState::Ready
        );
        let manifest = super::load_manifest_if_exists(&ctx.manifest_path())
            .expect("read")
            .expect("manifest");
        assert_eq!(manifest.port, 3128);
        assert_eq!(manifest.wsl_configured_port, None);
    }

    #[test]
    fn port_upgrade_rollback_tracks_both_clean_and_failed_applied_distro_restore() {
        struct ScriptedRestoreWsl {
            inner: MockWsl,
            fail_restore_ubuntu: AtomicBool,
        }

        impl WslController for ScriptedRestoreWsl {
            fn is_available(&self) -> bool {
                self.inner.is_available()
            }

            fn list_distros(&self) -> Result<Vec<WslDistroInfo>, SetupError> {
                self.inner.list_distros()
            }

            fn apply_distro_proxy(&self, distro: &str, port: u16) -> Result<(), SetupError> {
                if self.fail_restore_ubuntu.load(Ordering::SeqCst)
                    && distro.eq_ignore_ascii_case("Ubuntu-26.04")
                    && port == 3128
                {
                    return Err(SetupError::WslFailure(
                        "simulated rollback restore failure on Ubuntu-26.04".to_owned(),
                    ));
                }
                self.inner.apply_distro_proxy(distro, port)
            }

            fn remove_distro_proxy(&self, distro: &str) -> Result<(), SetupError> {
                self.inner.remove_distro_proxy(distro)
            }

            fn check_distro_proxy(&self, distro: &str, port: u16) -> Result<bool, SetupError> {
                self.inner.check_distro_proxy(distro, port)
            }

            fn shutdown_wsl(&self) -> Result<(), SetupError> {
                self.inner.shutdown_wsl()
            }
        }

        let tmp = TempTestDir::new("msi_applied_wsl_rollback");
        let mut ctx = make_ctx(&tmp.0);
        let default_exe = ctx.default_install_dir.join("pacgate.exe");
        fs::create_dir_all(&ctx.default_install_dir).expect("mkdir");
        fs::write(&default_exe, b"MZ-V1").expect("write v1");
        ctx.current_exe = default_exe;

        let env = MockEnv::new(false);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let mut base_wsl = MockWsl::with_ubuntu();
        base_wsl.distros.push(WslDistroInfo {
            name: "Debian".to_owned(),
            is_default: false,
            version: 2,
        });
        let wsl = ScriptedRestoreWsl {
            inner: base_wsl,
            fail_restore_ubuntu: AtomicBool::new(false),
        };
        let probe = MockProbe(listening);
        let resolved_3128 = resolve_policy(None, CliOverrides::default()).expect("3128");
        let resolved_8118 = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(8118),
                ..CliOverrides::default()
            },
        )
        .expect("8118");
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();

        // 1. Install on 3128 configuring only default distro (`Ubuntu-26.04`).
        let base_opts = InstallCliOptions {
            in_place: true,
            rollback_on_failure: true,
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            verbose: true,
            ..InstallCliOptions::default()
        };
        assert_eq!(
            run_install(
                &base_opts,
                &resolved_3128,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .expect("v1 install"),
            ExitCode::SUCCESS
        );

        // 2. Port-changing upgrade targeting `all` where `Ubuntu-26.04` migrates to 8118 and new
        //    `Debian` fails: clean rollback restores `Ubuntu-26.04` to 3128 and removes `Debian`.
        *wsl.inner.fail_apply_for.lock().expect("lock") = Some("Debian".to_owned());
        let all_opts = InstallCliOptions {
            wsl_distro: WslDistroTarget::All,
            ..base_opts.clone()
        };
        out.clear();
        assert!(
            run_install(
                &all_opts,
                &resolved_8118,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .is_err()
        );
        assert_eq!(
            wsl.inner
                .configured_ports
                .lock()
                .expect("lock")
                .get("Ubuntu-26.04")
                .copied(),
            Some(3128)
        );
        let clean_manifest = super::load_manifest_if_exists(&ctx.manifest_path())
            .expect("read")
            .expect("manifest");
        assert_eq!(clean_manifest.wsl_configured_port, Some(3128));
        assert_eq!(
            clean_manifest.configured_wsl_distros,
            vec!["Ubuntu-26.04".to_owned()]
        );
        assert!(String::from_utf8_lossy(&out).contains("complete=true, host_ok=true, wsl_ok=true"));

        // 3. Repeat when restoring `Ubuntu-26.04` back to 3128 ALSO fails: `Ubuntu-26.04` remains
        //    at 8118 in guest state, so rollback MUST clear `wsl_configured_port` to `None` and
        //    report `complete=false, host_ok=true, wsl_ok=false`.
        wsl.fail_restore_ubuntu.store(true, Ordering::SeqCst);
        out.clear();
        assert!(
            run_install(
                &all_opts,
                &resolved_8118,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                &mut stdin,
                &mut out,
            )
            .is_err()
        );
        assert_eq!(
            wsl.inner
                .configured_ports
                .lock()
                .expect("lock")
                .get("Ubuntu-26.04")
                .copied(),
            Some(8118)
        );
        let pending_manifest = super::load_manifest_if_exists(&ctx.manifest_path())
            .expect("read")
            .expect("manifest");
        assert_eq!(pending_manifest.port, 3128);
        assert_eq!(pending_manifest.wsl_configured_port, None);
        assert!(
            String::from_utf8_lossy(&out).contains("complete=false, host_ok=true, wsl_ok=false")
        );
    }

    #[test]
    fn fresh_install_rollback_on_failure_cleans_up_host_state_and_manifest() {
        let tmp = TempTestDir::new("msi_fresh_rollback");
        let mut ctx = make_ctx(&tmp.0);
        let default_exe = ctx.default_install_dir.join("pacgate.exe");
        fs::create_dir_all(&ctx.default_install_dir).expect("mkdir");
        fs::write(&default_exe, b"MZ-FRESH").expect("write fresh");
        ctx.current_exe = default_exe;

        let env = MockEnv::new(true);
        env.seed("Path", r"%USERPROFILE%\bin", EnvValueKind::ExpandSz);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        *wsl.fail_apply_for.lock().expect("lock") = Some("Ubuntu-26.04".to_owned());
        let probe = MockProbe(listening);
        let resolved = resolve_policy(None, CliOverrides::default()).expect("3128");
        let mut stdin = Cursor::new(Vec::new());
        let mut out = Vec::new();

        let opts = InstallCliOptions {
            in_place: true,
            rollback_on_failure: true,
            yes: true,
            no_restart_wsl: true,
            skip_diagnose: true,
            ..InstallCliOptions::default()
        };
        let err = run_install(
            &opts, &resolved, "test-os", &ctx, &env, &sched, &wsl, &probe, &DummyPac, DummyDns,
            &DummyAuth, &mut stdin, &mut out,
        )
        .expect_err("WSL failure must abort fresh install");
        assert!(matches!(err, SetupError::WslFailure(_)));

        assert_eq!(
            sched.query_task(&ctx.task_name()).expect("q"),
            TaskState::NotInstalled
        );
        assert_eq!(env.get("Path").expect("Path").value, r"%USERPROFILE%\bin");
        assert!(env.get("HTTP_PROXY").is_none());
        assert!(env.get("HTTPS_PROXY").is_none());
        assert!(env.get("NO_PROXY").is_none());
        assert!(!ctx.wslconfig_path().exists());
        assert!(!ctx.manifest_path().exists());
    }

    struct FailingPac;
    impl PacResolver for FailingPac {
        fn resolve(&self, _url: &str, _force: bool) -> Result<PacResolution, PacError> {
            Err(PacError::Unreachable {
                code: 12167,
                detail: "unable to download proxy auto-config script".to_owned(),
            })
        }

        fn describe_config(&self) -> Result<IeProxySnapshot, PacError> {
            Ok(IeProxySnapshot {
                auto_detect: false,
                auto_config_url: Some("https://pac.corp.example/proxy.pac".to_owned()),
                static_proxy: None,
                static_bypass: None,
            })
        }
    }

    #[test]
    fn guided_setup_install_en_and_fr_hide_internals_and_accept_oui() {
        let tmp = TempTestDir::new("guided_en_fr");
        let mut ctx = make_ctx(&tmp.0);
        ctx.is_interactive = true;
        let exe = tmp.0.join("pacgate.exe");
        fs::write(&exe, b"MZ-TEST").expect("write");
        ctx.current_exe = exe;

        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);
        let resolved = resolve_policy(None, CliOverrides::default()).expect("3128");
        let opts = InstallCliOptions::default();

        // English fresh install via wrapper
        let mut en_in = Cursor::new(b"y\n".to_vec());
        let mut en_out = Vec::new();
        let rc_en = super::run_install_with_ui(
            &opts,
            &resolved,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            UiLang::En,
            true,
            &mut en_in,
            &mut en_out,
        )
        .expect("en install");
        assert_eq!(rc_en, ExitCode::SUCCESS);
        let en = String::from_utf8(en_out).expect("utf8");
        assert!(en.contains("Welcome to pacgate Setup"));
        assert!(en.contains("Check installer file"));
        assert!(en.contains("Configure Linux (WSL: Ubuntu-26.04)"));
        assert!(en.contains("Restart now? [y/N]: "));
        assert!(en.contains("Test company network connection"));
        assert!(en.contains("All set."));
        for scary in [
            "HKCU\\Environment",
            "WM_SETTINGCHANGE",
            "install-state.ini",
            "dnsTunneling",
            "token_bytes",
            "SPNEGO",
        ] {
            assert!(
                !en.contains(scary),
                "unexpected technical text '{scary}' in EN output:\n{en}"
            );
        }
        assert_eq!(wsl.shutdowns.load(Ordering::SeqCst), 1);

        // French upgrade answering `oui` to [o/N]
        let mut fr_in = Cursor::new(b"oui\n".to_vec());
        let mut fr_out = Vec::new();
        let rc_fr = super::run_install_with_ui(
            &opts,
            &resolved,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            UiLang::Fr,
            true,
            &mut fr_in,
            &mut fr_out,
        )
        .expect("fr upgrade");
        assert_eq!(rc_fr, ExitCode::SUCCESS);
        let fr = String::from_utf8(fr_out).expect("utf8");
        assert!(fr.contains("Mise à jour de pacgate"));
        assert!(fr.contains("Redémarrer ? [o/N] : "));
        assert!(fr.contains("Tout est prêt."));
        assert!(!fr.contains("HKCU\\Environment"));
        assert_eq!(wsl.shutdowns.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn guided_setup_install_surfaces_off_vpn_warning_and_verbose_keeps_diagnose() {
        let tmp = TempTestDir::new("guided_warn_verbose");
        let mut ctx = make_ctx(&tmp.0);
        let exe = tmp.0.join("pacgate.exe");
        fs::write(&exe, b"MZ-TEST").expect("write");
        ctx.current_exe = exe;

        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let mut wsl = MockWsl::with_ubuntu();
        wsl.available = false;
        let probe = MockProbe(listening);
        let resolved = resolve_policy(None, CliOverrides::default()).expect("3128");
        let mut stdin = Cursor::new(Vec::new());

        let mut warn_out = Vec::new();
        let rc = super::run_install_with_ui(
            &InstallCliOptions {
                no_restart_wsl: true,
                ..InstallCliOptions::default()
            },
            &resolved,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &FailingPac,
            DummyDns,
            &DummyAuth,
            UiLang::En,
            false,
            &mut stdin,
            &mut warn_out,
        )
        .expect("off-vpn install");
        assert_eq!(rc, ExitCode::SUCCESS);
        let warn_text = String::from_utf8(warn_out).expect("utf8");
        assert!(warn_text.contains("Check system readiness"));
        assert!(warn_text.contains("Skipped (not installed)"));
        assert!(warn_text.contains("Needs attention"));
        assert!(warn_text.contains("You may be off VPN."));
        assert!(!warn_text.contains("PAC UNREACHABLE"));
        assert!(!warn_text.contains("All set."));

        let mut verbose_out = Vec::new();
        let rc_v = super::run_install_with_ui(
            &InstallCliOptions {
                no_restart_wsl: true,
                verbose: true,
                ..InstallCliOptions::default()
            },
            &resolved,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &FailingPac,
            DummyDns,
            &DummyAuth,
            UiLang::Fr,
            true,
            &mut stdin,
            &mut verbose_out,
        )
        .expect("verbose install");
        assert_eq!(rc_v, ExitCode::SUCCESS);
        let v_text = String::from_utf8(verbose_out).expect("utf8");
        assert!(v_text.contains("=== Installing pacgate"));
        assert!(v_text.contains("HKCU\\Environment"));
        assert!(v_text.contains("PAC UNREACHABLE"));
    }

    #[test]
    fn guided_setup_status_and_uninstall_support_en_and_fr() {
        let tmp = TempTestDir::new("guided_status_uninstall");
        let mut ctx = make_ctx(&tmp.0);
        let exe = tmp.0.join("pacgate.exe");
        fs::write(&exe, b"MZ-TEST").expect("write");
        ctx.current_exe = exe;

        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);
        let resolved = resolve_policy(None, CliOverrides::default()).expect("3128");
        let mut stdin = Cursor::new(Vec::new());

        // Not installed status
        let mut st_missing = Vec::new();
        assert_eq!(
            super::run_status_with_ui(
                &resolved,
                None,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                false,
                UiLang::Fr,
                &mut st_missing,
            )
            .expect("status"),
            ExitCode::FAILURE
        );
        assert!(
            String::from_utf8(st_missing)
                .expect("utf8")
                .contains("pas encore installé")
        );

        // Install, then check healthy status in EN and FR
        assert_eq!(
            super::run_install_with_ui(
                &InstallCliOptions {
                    no_restart_wsl: true,
                    skip_diagnose: true,
                    ..InstallCliOptions::default()
                },
                &resolved,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                UiLang::En,
                true,
                &mut stdin,
                &mut Vec::new(),
            )
            .expect("install"),
            ExitCode::SUCCESS
        );

        let mut st_fr = Vec::new();
        assert_eq!(
            super::run_status_with_ui(
                &resolved,
                None,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                false,
                UiLang::Fr,
                &mut st_fr,
            )
            .expect("status fr"),
            ExitCode::SUCCESS
        );
        let st_fr_text = String::from_utf8(st_fr).expect("utf8");
        assert!(st_fr_text.contains("Tout fonctionne correctement."));
        assert!(st_fr_text.contains("pacgate status --verbose"));
        assert!(!st_fr_text.contains("HKCU\\Environment"));

        // French uninstall
        let mut u_fr = Vec::new();
        assert_eq!(
            super::run_uninstall_with_ui(
                &UninstallCliOptions {
                    no_restart_wsl: true,
                    ..UninstallCliOptions::default()
                },
                3128,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                UiLang::Fr,
                true,
                &mut stdin,
                &mut u_fr,
            )
            .expect("uninstall fr"),
            ExitCode::SUCCESS
        );
        let u_fr_text = String::from_utf8(u_fr).expect("utf8");
        assert!(u_fr_text.contains("Désinstallation de pacgate"));
        assert!(u_fr_text.contains("Vérifier le fichier de désinstallation"));
        assert!(u_fr_text.contains("pacgate est désinstallé."));

        // Second uninstall when already removed
        let mut u_en = Vec::new();
        assert_eq!(
            super::run_uninstall_with_ui(
                &UninstallCliOptions::default(),
                3128,
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                UiLang::En,
                false,
                &mut stdin,
                &mut u_en,
            )
            .expect("uninstall empty"),
            ExitCode::SUCCESS
        );
        assert!(
            String::from_utf8(u_en)
                .expect("utf8")
                .contains("Nothing needed to be removed.")
        );
    }

    #[test]
    fn guided_setup_keeps_port_drift_warnings_and_deferred_wsl_restart_hint() {
        let tmp = TempTestDir::new("guided_codex_fixes");
        let mut ctx = make_ctx(&tmp.0);
        let exe = tmp.0.join("pacgate.exe");
        fs::write(&exe, b"MZ-TEST").expect("write");
        ctx.current_exe = exe;

        let env = MockEnv::new(true);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);
        let resolved_3128 = resolve_policy(None, CliOverrides::default()).expect("3128");
        let resolved_8118 = resolve_policy(
            None,
            CliOverrides {
                listen_port: Some(8118),
                ..CliOverrides::default()
            },
        )
        .expect("8118");
        let mut stdin = Cursor::new(Vec::new());

        // 1. Fresh non-interactive install off VPN with WSL mutation must still remind to restart WSL.
        let mut off_vpn_out = Vec::new();
        assert_eq!(
            super::run_install_with_ui(
                &InstallCliOptions {
                    yes: true,
                    ..InstallCliOptions::default()
                },
                &resolved_3128,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &FailingPac,
                DummyDns,
                &DummyAuth,
                UiLang::En,
                false,
                &mut stdin,
                &mut off_vpn_out,
            )
            .expect("off-vpn wsl install"),
            ExitCode::SUCCESS
        );
        let off_vpn_text = String::from_utf8(off_vpn_out).expect("utf8");
        assert!(off_vpn_text.contains("You may be off VPN."));
        assert!(off_vpn_text.contains("Run 'pacgate --diagnose' to test the connection again."));
        assert!(!off_vpn_text.contains("Run 'pacgate status' to check again."));
        assert!(off_vpn_text.contains("Remember to restart WSL when you are ready"));

        // 2. Port-changing upgrade with --no-env --no-wsl must warn clearly in default mode.
        let mut drift_out = Vec::new();
        assert_eq!(
            super::run_install_with_ui(
                &InstallCliOptions {
                    no_env: true,
                    no_wsl: true,
                    yes: true,
                    ..InstallCliOptions::default()
                },
                &resolved_8118,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                UiLang::En,
                false,
                &mut stdin,
                &mut drift_out,
            )
            .expect("drift upgrade"),
            ExitCode::SUCCESS
        );
        let drift_text = String::from_utf8(drift_out).expect("utf8");
        assert!(drift_text.contains("still use port 3128 (--no-env was used)"));
        assert!(drift_text.contains("still uses port 3128 (--no-wsl was used)"));
        assert!(drift_text.contains("Needs attention"));
        assert!(!drift_text.contains("All set."));

        // 3. Post-cleanup WSL shutdown failure during uninstall must be distinguished from
        //    incomplete distro cleanup (manifest is already gone).
        struct FailingShutdownWsl(MockWsl);
        impl WslController for FailingShutdownWsl {
            fn is_available(&self) -> bool {
                self.0.is_available()
            }
            fn list_distros(&self) -> Result<Vec<WslDistroInfo>, SetupError> {
                self.0.list_distros()
            }
            fn apply_distro_proxy(&self, distro: &str, port: u16) -> Result<(), SetupError> {
                self.0.apply_distro_proxy(distro, port)
            }
            fn remove_distro_proxy(&self, distro: &str) -> Result<(), SetupError> {
                self.0.remove_distro_proxy(distro)
            }
            fn check_distro_proxy(&self, distro: &str, port: u16) -> Result<bool, SetupError> {
                self.0.check_distro_proxy(distro, port)
            }
            fn shutdown_wsl(&self) -> Result<(), SetupError> {
                Err(SetupError::WslFailure("wsl --shutdown failed".to_owned()))
            }
        }
        let fail_shutdown_wsl = FailingShutdownWsl(wsl);
        let err = super::run_uninstall_with_ui(
            &UninstallCliOptions {
                restart_wsl: true,
                ..UninstallCliOptions::default()
            },
            3128,
            &ctx,
            &env,
            &sched,
            &fail_shutdown_wsl,
            &probe,
            UiLang::En,
            false,
            &mut stdin,
            &mut Vec::new(),
        )
        .expect_err("shutdown failure must surface");
        assert!(!ctx.manifest_path().exists());
        match err {
            SetupError::WslFailure(ref msg) => {
                assert!(msg.starts_with(super::WSL_RESTART_FAILED_PREFIX));
                assert!(!msg.starts_with(super::INCOMPLETE_UNINSTALL_PREFIX));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn install_persists_preserves_rolls_back_and_clears_curl_user_agent_mode() {
        use pacgate_core::policy::UserAgentMode;
        use pacgate_core::setup::manifest::InstallManifest;

        let tmp = TempTestDir::new("user_agent_lifecycle");
        let mut ctx = make_ctx(&tmp.0);
        let exe = tmp.0.join("pacgate.exe");
        fs::write(&exe, b"MZ-TEST").expect("write");
        ctx.current_exe = exe;

        let env = MockEnv::new(false);
        let listening = std::sync::Arc::new(AtomicBool::new(false));
        let sched = MockScheduler::new(std::sync::Arc::clone(&listening));
        let wsl = MockWsl::with_ubuntu();
        let probe = MockProbe(listening);
        let resolved_default = resolve_policy(None, CliOverrides::default()).expect("default");
        let resolved_curl = resolve_policy(
            None,
            CliOverrides {
                user_agent_mode: Some(UserAgentMode::Curl),
                ..CliOverrides::default()
            },
        )
        .expect("curl");
        let mut stdin = Cursor::new(Vec::new());

        // 1. Dry-run reports curl mode without mutating state.
        let mut dry_out = Vec::new();
        assert_eq!(
            super::run_install_with_ui(
                &InstallCliOptions {
                    user_agent_mode: Some(UserAgentMode::Curl),
                    dry_run: true,
                    yes: true,
                    no_wsl: true,
                    ..InstallCliOptions::default()
                },
                &resolved_curl,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                UiLang::En,
                false,
                &mut stdin,
                &mut dry_out,
            )
            .expect("dry-run"),
            ExitCode::SUCCESS
        );
        let dry_text = String::from_utf8(dry_out).expect("utf8");
        assert!(dry_text.contains("User-Agent mode: curl (curl/8.14.1)"));
        assert!(!ctx.manifest_path().exists());

        // 2. Install with --user-agent curl wires Scheduled Task XML and saves manifest.
        assert_eq!(
            super::run_install_with_ui(
                &InstallCliOptions {
                    user_agent_mode: Some(UserAgentMode::Curl),
                    yes: true,
                    no_wsl: true,
                    skip_diagnose: true,
                    ..InstallCliOptions::default()
                },
                &resolved_curl,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                UiLang::En,
                false,
                &mut stdin,
                &mut Vec::new(),
            )
            .expect("install curl"),
            ExitCode::SUCCESS
        );
        assert!(
            sched
                .last_xml
                .lock()
                .expect("lock")
                .as_deref()
                .is_some_and(|xml| xml.contains("--user-agent curl</Arguments>"))
        );
        let manifest_raw = fs::read_to_string(ctx.manifest_path()).expect("read manifest");
        assert!(manifest_raw.contains("user_agent_mode=curl\n"));

        // 3. `pacgate status --verbose` reports user_agent=curl from manifest.
        let mut status_out = Vec::new();
        let _ = super::run_status_with_ui(
            &resolved_default,
            None,
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            true,
            UiLang::En,
            &mut status_out,
        )
        .expect("status");
        let status_text = String::from_utf8(status_out).expect("utf8");
        assert!(status_text.contains("user_agent=curl"));

        // 4. Upgrade without --user-agent preserves curl mode (e.g. MSI upgrade).
        assert_eq!(
            super::run_install_with_ui(
                &InstallCliOptions {
                    yes: true,
                    no_wsl: true,
                    skip_diagnose: true,
                    ..InstallCliOptions::default()
                },
                &resolved_default,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                UiLang::En,
                false,
                &mut stdin,
                &mut Vec::new(),
            )
            .expect("upgrade without flag"),
            ExitCode::SUCCESS
        );
        assert!(
            sched
                .last_xml
                .lock()
                .expect("lock")
                .as_deref()
                .is_some_and(|xml| xml.contains("--user-agent curl</Arguments>"))
        );

        // 5. Failed upgrade with --user-agent forward and --rollback-on-failure restores curl XML and manifest.
        *wsl.fail_apply_for.lock().expect("lock") = Some("Ubuntu-26.04".to_owned());
        let _ = super::run_install_with_ui(
            &InstallCliOptions {
                user_agent_mode: Some(UserAgentMode::Forward),
                rollback_on_failure: true,
                yes: true,
                no_restart_wsl: true,
                skip_diagnose: true,
                ..InstallCliOptions::default()
            },
            &resolved_default,
            "test-os",
            &ctx,
            &env,
            &sched,
            &wsl,
            &probe,
            &DummyPac,
            DummyDns,
            &DummyAuth,
            UiLang::En,
            false,
            &mut stdin,
            &mut Vec::new(),
        )
        .expect_err("simulated WSL failure");
        *wsl.fail_apply_for.lock().expect("lock") = None;
        assert!(
            sched
                .last_xml
                .lock()
                .expect("lock")
                .as_deref()
                .is_some_and(|xml| xml.contains("--user-agent curl</Arguments>"))
        );
        let rolled_back_manifest =
            InstallManifest::parse(&fs::read_to_string(ctx.manifest_path()).expect("read"))
                .expect("parse");
        assert_eq!(rolled_back_manifest.user_agent_mode, UserAgentMode::Curl);

        // 6. Explicit --user-agent forward switches task XML and manifest back to forward.
        assert_eq!(
            super::run_install_with_ui(
                &InstallCliOptions {
                    user_agent_mode: Some(UserAgentMode::Forward),
                    yes: true,
                    no_wsl: true,
                    skip_diagnose: true,
                    ..InstallCliOptions::default()
                },
                &resolved_default,
                "test-os",
                &ctx,
                &env,
                &sched,
                &wsl,
                &probe,
                &DummyPac,
                DummyDns,
                &DummyAuth,
                UiLang::En,
                false,
                &mut stdin,
                &mut Vec::new(),
            )
            .expect("switch back to forward"),
            ExitCode::SUCCESS
        );
        assert!(
            sched
                .last_xml
                .lock()
                .expect("lock")
                .as_deref()
                .is_some_and(|xml| !xml.contains("--user-agent"))
        );
        let cleared_manifest =
            InstallManifest::parse(&fs::read_to_string(ctx.manifest_path()).expect("read"))
                .expect("parse");
        assert_eq!(cleared_manifest.user_agent_mode, UserAgentMode::Forward);
    }
}
