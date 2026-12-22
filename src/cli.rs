// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency CLI argument parser for `pacgate`.

use std::path::PathBuf;

use pacgate_core::log::LogLevel;
use pacgate_core::policy::{CliOverrides, UserAgentMode};
use pacgate_core::proxy_pin::parse_proxy_pin_list;
use pacgate_core::setup::env_block::is_internal_wsl_distro;
use pacgate_core::setup::{WslDistroTarget, WslNetworkingChoice};

/// Default generic probe URLs used by `--diagnose` when no URLs are passed on the command line.
pub const DEFAULT_DIAGNOSE_URLS: [&str; 3] = [
    "https://github.com/",
    "https://ghcr.io/",
    "https://archive.ubuntu.com/",
];

/// Options parsed for `pacgate install`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstallCliOptions {
    pub install_dir: Option<PathBuf>,
    pub in_place: bool,
    pub start_only: bool,
    pub rollback_on_failure: bool,
    pub no_path: bool,
    pub no_env: bool,
    pub no_wsl: bool,
    pub wsl_distro: WslDistroTarget,
    pub wsl_networking_mode: WslNetworkingChoice,
    pub restart_wsl: bool,
    pub no_restart_wsl: bool,
    pub yes: bool,
    pub dry_run: bool,
    pub skip_diagnose: bool,
    pub verbose: bool,
    pub user_agent_mode: Option<UserAgentMode>,
}

/// Options parsed for `pacgate uninstall`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UninstallCliOptions {
    pub keep_binary: bool,
    pub stop_only: bool,
    pub no_wsl: bool,
    pub restart_wsl: bool,
    pub no_restart_wsl: bool,
    pub yes: bool,
    pub dry_run: bool,
    pub verbose: bool,
}

/// Selected CLI execution mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunMode {
    /// Run the loopback HTTP/HTTPS forward proxy daemon.
    Serve,
    /// Evaluate PAC, CNAME canonicalization, and optional proxy pinning for a single URL.
    CheckUrl(String),
    /// Run comprehensive diagnostics across one or more target URLs.
    Diagnose(Vec<String>),
    /// Perform self-contained per-user installation (binary, logon task, env, WSL).
    Install(InstallCliOptions),
    /// Revert per-user installation using `install-state.ini`.
    Uninstall(UninstallCliOptions),
    /// Inspect health of installed binary, Scheduled Task, listener, User env, and WSL.
    Status { verbose: bool },
    /// Print version string and exit.
    Version,
    /// Print usage text and exit.
    Help,
}

/// Parsed command-line arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCli {
    pub mode: RunMode,
    pub overrides: CliOverrides,
    pub log_file: Option<PathBuf>,
    pub disable_log_file: bool,
    pub log_stderr: bool,
}

/// Returns concise usage text for `--help`.
#[must_use]
pub fn usage_text() -> &'static str {
    "pacgate — Local Windows HTTP/HTTPS forward proxy with live WinHTTP PAC & Kerberos SSPI\n\
\n\
USAGE:\n\
    pacgate [OPTIONS]\n\
    pacgate install [INSTALL_OPTIONS]\n\
    pacgate uninstall [UNINSTALL_OPTIONS]\n\
    pacgate status [-p, --port <1..65535>] [--verbose]\n\
    pacgate --check-url <URL> [OPTIONS]\n\
    pacgate --diagnose [URL...] [OPTIONS]\n\
\n\
PROXY & DIAGNOSTIC OPTIONS:\n\
    -p, --port <1..65535>           Loopback TCP port on 127.0.0.1 (default: 3128)\n\
        --allowed-proxies <LIST>    Optional comma/semicolon-separated upstream proxy pins\n\
                                    (DNS suffixes like .corp.example and/or IP/CIDR entries;\n\
                                    empty by default to follow live Windows PAC verbatim)\n\
        --allow-direct-off-vpn      Route DIRECT when PAC is unreachable (rejected if locked\n\
                                    by HKLM\\SOFTWARE\\Policies\\pacgate)\n\
        --user-agent <MODE>         Upstream proxy User-Agent: forward | curl (default: forward)\n\
        --log-level <LEVEL>         Log verbosity: error, warn, info, debug (default: info)\n\
        --log-file <PATH>           Rotating log file path (default on Windows:\n\
                                    %LOCALAPPDATA%\\pacgate\\logs\\pacgate.log)\n\
        --no-log-file               Disable file logging\n\
        --log-stderr                Also emit redacted structured logs to stderr\n\
        --check-url <URL>           Evaluate PAC, CNAME, and proxy pinning for one URL\n\
        --diagnose [URL...]         Inspect HKLM policy, WinHTTP IE config, PAC, CNAME, and\n\
                                    Kerberos SSPI (Negotiate !ntlm + raw Kerberos)\n\
\n\
INSTALL OPTIONS (`pacgate install`):\n\
        --install-dir <DIR>         Target directory (default: %LOCALAPPDATA%\\Programs\\pacgate)\n\
        --in-place                  Register current executable without copying\n\
        --start-only                Start an existing stopped logon task and exit\n\
        --rollback-on-failure       Restore prior managed state if a migration/upgrade fails\n\
    -p, --port <1..65535>           Loopback proxy port (subject to HKLM GPO locks)\n\
        --user-agent <MODE>         Upstream proxy User-Agent: forward | curl (default: keep\n\
                                    existing on upgrade, or forward on fresh install)\n\
        --no-path                   Do not add install directory to Windows User PATH\n\
        --no-env                    Do not set HKCU\\Environment proxy variables\n\
        --no-wsl                    Do not update .wslconfig or WSL2 Linux distros\n\
        --wsl-distro <NAME|all>     Target WSL distro or 'all' (default: default user distro)\n\
        --wsl-networking-mode <M>   auto | consomme | mirrored | keep (default: auto)\n\
        --restart-wsl               Run 'wsl --shutdown' after updating WSL config\n\
        --no-restart-wsl            Do not prompt or run 'wsl --shutdown'\n\
    -y, --yes                       Non-interactive mode (no prompts)\n\
        --dry-run                   Print planned actions without making changes\n\
        --skip-diagnose             Skip post-install PAC/Kerberos diagnostics\n\
        --verbose                   Show detailed technical output and full diagnostics\n\
\n\
UNINSTALL OPTIONS (`pacgate uninstall`):\n\
        --keep-binary               Revert config and task without deleting pacgate.exe\n\
        --stop-only                 Stop running pacgate task/daemon and exit\n\
        --no-wsl                    Leave .wslconfig and WSL2 distros untouched\n\
        --restart-wsl               Run 'wsl --shutdown' after reverting WSL config\n\
        --no-restart-wsl            Do not prompt or run 'wsl --shutdown'\n\
    -y, --yes                       Non-interactive mode (no prompts)\n\
        --dry-run                   Print planned uninstall actions without making changes\n\
        --verbose                   Show detailed technical output\n\
\n\
GENERAL:\n\
    -V, --version                   Print version and platform\n\
    -h, --help                      Print this help message\n"
}

/// Parses command-line arguments (excluding argv[0]).
pub fn parse_args<I, S>(args: I) -> Result<ParsedCli, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
    if let Some(first) = items.first().map(String::as_str) {
        match first {
            "install" => return parse_install_args(items.get(1..).unwrap_or(&[])),
            "uninstall" => return parse_uninstall_args(items.get(1..).unwrap_or(&[])),
            "status" => return parse_status_args(items.get(1..).unwrap_or(&[])),
            _ => {}
        }
    }

    let mut mode = RunMode::Serve;
    let mut overrides = CliOverrides::default();
    let mut log_file: Option<PathBuf> = None;
    let mut disable_log_file = false;
    let mut log_stderr = false;

    let mut i = 0usize;
    while i < items.len() {
        let Some(arg) = items.get(i) else {
            break;
        };

        if arg == "-h" || arg == "--help" {
            mode = RunMode::Help;
            return Ok(ParsedCli {
                mode,
                overrides,
                log_file,
                disable_log_file,
                log_stderr,
            });
        }
        if arg == "-V" || arg == "--version" {
            mode = RunMode::Version;
            return Ok(ParsedCli {
                mode,
                overrides,
                log_file,
                disable_log_file,
                log_stderr,
            });
        }
        if arg == "--allow-direct-off-vpn" {
            overrides.allow_direct_off_vpn = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--log-stderr" {
            log_stderr = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--no-log-file" {
            disable_log_file = true;
            i = i.saturating_add(1);
            continue;
        }

        if let Some(val) = take_option_value(&items, &mut i, "-p", "--port")? {
            overrides.listen_port = Some(parse_port_value(&val)?);
            continue;
        }

        if let Some(val) = take_option_value(&items, &mut i, "", "--allowed-proxies")? {
            let rules = parse_proxy_pin_list(&val).map_err(|e| e.to_string())?;
            overrides.allowed_proxies = Some(rules);
            continue;
        }

        if let Some(val) = take_option_value(&items, &mut i, "", "--user-agent")? {
            let mode = UserAgentMode::parse(&val).map_err(|e| e.to_string())?;
            overrides.user_agent_mode = Some(mode);
            continue;
        }

        if let Some(val) = take_option_value(&items, &mut i, "", "--log-level")? {
            let level = LogLevel::parse(&val).map_err(|e| e.to_string())?;
            overrides.log_level = Some(level);
            continue;
        }

        if let Some(val) = take_option_value(&items, &mut i, "", "--log-file")? {
            if val.trim().is_empty() {
                return Err("--log-file path must not be empty".to_owned());
            }
            log_file = Some(PathBuf::from(val));
            continue;
        }

        if let Some(val) = take_option_value(&items, &mut i, "", "--check-url")? {
            if !matches!(mode, RunMode::Serve) {
                return Err("--check-url cannot be combined with another action mode".to_owned());
            }
            validate_probe_url(&val)?;
            mode = RunMode::CheckUrl(val);
            continue;
        }

        if arg == "--diagnose" {
            if !matches!(mode, RunMode::Serve) {
                return Err("--diagnose cannot be combined with another action mode".to_owned());
            }
            i = i.saturating_add(1);
            let mut urls = Vec::new();
            while let Some(next) = items.get(i) {
                if next.starts_with('-') {
                    break;
                }
                validate_probe_url(next)?;
                urls.push(next.clone());
                i = i.saturating_add(1);
            }
            if urls.is_empty() {
                urls = DEFAULT_DIAGNOSE_URLS
                    .iter()
                    .map(|u| (*u).to_owned())
                    .collect();
            }
            mode = RunMode::Diagnose(urls);
            continue;
        }

        return Err(format!("unknown argument '{arg}' (use --help for usage)"));
    }

    Ok(ParsedCli {
        mode,
        overrides,
        log_file,
        disable_log_file,
        log_stderr,
    })
}

fn parse_install_args(items: &[String]) -> Result<ParsedCli, String> {
    let mut opts = InstallCliOptions::default();
    let mut overrides = CliOverrides::default();
    let mut i = 0usize;

    while i < items.len() {
        let Some(arg) = items.get(i) else {
            break;
        };

        if arg == "-h" || arg == "--help" {
            return Ok(simple_parsed(RunMode::Help));
        }
        if arg == "-V" || arg == "--version" {
            return Ok(simple_parsed(RunMode::Version));
        }
        if arg == "--in-place" {
            opts.in_place = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--start-only" {
            opts.start_only = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--rollback-on-failure" {
            opts.rollback_on_failure = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--no-path" {
            opts.no_path = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--no-env" {
            opts.no_env = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--no-wsl" {
            opts.no_wsl = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--restart-wsl" {
            opts.restart_wsl = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--no-restart-wsl" {
            opts.no_restart_wsl = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "-y" || arg == "--yes" {
            opts.yes = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--dry-run" {
            opts.dry_run = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--skip-diagnose" {
            opts.skip_diagnose = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--verbose" {
            opts.verbose = true;
            i = i.saturating_add(1);
            continue;
        }

        if let Some(val) = take_option_value(items, &mut i, "-p", "--port")? {
            overrides.listen_port = Some(parse_port_value(&val)?);
            continue;
        }

        if let Some(val) = take_option_value(items, &mut i, "", "--user-agent")? {
            let mode = UserAgentMode::parse(&val).map_err(|e| e.to_string())?;
            opts.user_agent_mode = Some(mode);
            overrides.user_agent_mode = Some(mode);
            continue;
        }

        if let Some(val) = take_option_value(items, &mut i, "", "--install-dir")? {
            if val.trim().is_empty() {
                return Err("--install-dir must not be empty".to_owned());
            }
            opts.install_dir = Some(PathBuf::from(val));
            continue;
        }

        if let Some(val) = take_option_value(items, &mut i, "", "--wsl-distro")? {
            let target = WslDistroTarget::parse(&val).map_err(|e| e.to_string())?;
            if let WslDistroTarget::Named(ref name) = target
                && is_internal_wsl_distro(name)
            {
                return Err(format!(
                    "invalid --wsl-distro '{name}': internal runtime distribution cannot be modified"
                ));
            }
            opts.wsl_distro = target;
            continue;
        }

        if let Some(val) = take_option_value(items, &mut i, "", "--wsl-networking-mode")? {
            opts.wsl_networking_mode =
                WslNetworkingChoice::parse(&val).map_err(|e| e.to_string())?;
            continue;
        }

        return Err(format!(
            "unknown 'install' argument '{arg}' (use --help for usage)"
        ));
    }

    if opts.in_place && opts.install_dir.is_some() {
        return Err("--in-place cannot be combined with --install-dir".to_owned());
    }
    if opts.restart_wsl && opts.no_restart_wsl {
        return Err("--restart-wsl cannot be combined with --no-restart-wsl".to_owned());
    }

    Ok(ParsedCli {
        mode: RunMode::Install(opts),
        overrides,
        log_file: None,
        disable_log_file: false,
        log_stderr: false,
    })
}

fn parse_uninstall_args(items: &[String]) -> Result<ParsedCli, String> {
    let mut opts = UninstallCliOptions::default();
    let mut i = 0usize;

    while i < items.len() {
        let Some(arg) = items.get(i) else {
            break;
        };

        if arg == "-h" || arg == "--help" {
            return Ok(simple_parsed(RunMode::Help));
        }
        if arg == "-V" || arg == "--version" {
            return Ok(simple_parsed(RunMode::Version));
        }
        if arg == "--keep-binary" {
            opts.keep_binary = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--stop-only" {
            opts.stop_only = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--no-wsl" {
            opts.no_wsl = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--restart-wsl" {
            opts.restart_wsl = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--no-restart-wsl" {
            opts.no_restart_wsl = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "-y" || arg == "--yes" {
            opts.yes = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--dry-run" {
            opts.dry_run = true;
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--verbose" {
            opts.verbose = true;
            i = i.saturating_add(1);
            continue;
        }

        return Err(format!(
            "unknown 'uninstall' argument '{arg}' (use --help for usage)"
        ));
    }

    if opts.restart_wsl && opts.no_restart_wsl {
        return Err("--restart-wsl cannot be combined with --no-restart-wsl".to_owned());
    }

    Ok(ParsedCli {
        mode: RunMode::Uninstall(opts),
        overrides: CliOverrides::default(),
        log_file: None,
        disable_log_file: false,
        log_stderr: false,
    })
}

fn parse_status_args(items: &[String]) -> Result<ParsedCli, String> {
    let mut overrides = CliOverrides::default();
    let mut verbose = false;
    let mut i = 0usize;

    while i < items.len() {
        let Some(arg) = items.get(i) else {
            break;
        };

        if arg == "-h" || arg == "--help" {
            return Ok(simple_parsed(RunMode::Help));
        }
        if arg == "-V" || arg == "--version" {
            return Ok(simple_parsed(RunMode::Version));
        }
        if arg == "--verbose" {
            verbose = true;
            i = i.saturating_add(1);
            continue;
        }
        if let Some(val) = take_option_value(items, &mut i, "-p", "--port")? {
            overrides.listen_port = Some(parse_port_value(&val)?);
            continue;
        }

        return Err(format!(
            "unknown 'status' argument '{arg}' (use --help for usage)"
        ));
    }

    Ok(ParsedCli {
        mode: RunMode::Status { verbose },
        overrides,
        log_file: None,
        disable_log_file: false,
        log_stderr: false,
    })
}

fn simple_parsed(mode: RunMode) -> ParsedCli {
    ParsedCli {
        mode,
        overrides: CliOverrides::default(),
        log_file: None,
        disable_log_file: false,
        log_stderr: false,
    }
}

fn parse_port_value(val: &str) -> Result<u16, String> {
    let port = val
        .parse::<u16>()
        .map_err(|_| format!("invalid --port value '{val}' (expected 1..=65535)"))?;
    if port == 0 {
        return Err("invalid --port value '0' (expected 1..=65535)".to_owned());
    }
    Ok(port)
}

fn take_option_value(
    items: &[String],
    index: &mut usize,
    short: &str,
    long: &str,
) -> Result<Option<String>, String> {
    let Some(arg) = items.get(*index) else {
        return Ok(None);
    };

    if (!short.is_empty() && arg == short) || arg == long {
        let Some(val) = items.get(index.saturating_add(1)) else {
            return Err(format!("missing value for {long}"));
        };
        *index = index.saturating_add(2);
        return Ok(Some(val.clone()));
    }

    let eq_prefix = format!("{long}=");
    if let Some(val) = arg.strip_prefix(&eq_prefix) {
        *index = index.saturating_add(1);
        return Ok(Some(val.to_owned()));
    }

    Ok(None)
}

fn validate_probe_url(raw: &str) -> Result<(), String> {
    let lower = raw.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(format!(
            "invalid URL '{raw}': expected absolute http:// or https:// URL"
        ));
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!(
            "invalid URL '{raw}': contains whitespace or control characters"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use pacgate_core::log::LogLevel;
    use pacgate_core::policy::UserAgentMode;
    use pacgate_core::setup::{WslDistroTarget, WslNetworkingChoice};

    use super::{
        DEFAULT_DIAGNOSE_URLS, InstallCliOptions, RunMode, UninstallCliOptions, parse_args,
    };

    #[test]
    fn parses_defaults_and_serve_flags() {
        let parsed = parse_args([
            "--port",
            "8118",
            "--allow-direct-off-vpn",
            "--user-agent",
            "curl",
            "--log-stderr",
        ])
        .expect("parse");
        assert_eq!(parsed.mode, RunMode::Serve);
        assert_eq!(parsed.overrides.listen_port, Some(8118));
        assert!(parsed.overrides.allow_direct_off_vpn);
        assert_eq!(parsed.overrides.user_agent_mode, Some(UserAgentMode::Curl));
        assert!(parsed.log_stderr);
    }

    #[test]
    fn parses_equals_syntax_and_allowed_proxies() {
        let parsed = parse_args([
            "--port=3129",
            "--allowed-proxies=.corp.example,10.0.0.0/8",
            "--user-agent=forward",
            "--log-level=debug",
            "--log-file=/tmp/pacgate.log",
        ])
        .expect("parse");
        assert_eq!(parsed.overrides.listen_port, Some(3129));
        assert_eq!(
            parsed.overrides.allowed_proxies.as_ref().map(Vec::len),
            Some(2)
        );
        assert_eq!(
            parsed.overrides.user_agent_mode,
            Some(UserAgentMode::Forward)
        );
        assert_eq!(parsed.overrides.log_level, Some(LogLevel::Debug));
        assert!(parsed.log_file.is_some());
    }

    #[test]
    fn parses_diagnose_defaults_and_custom_urls() {
        let def = parse_args(["--diagnose"]).expect("default diagnose");
        let expected: Vec<String> = DEFAULT_DIAGNOSE_URLS
            .iter()
            .map(|u| (*u).to_owned())
            .collect();
        assert_eq!(def.mode, RunMode::Diagnose(expected));

        let custom = parse_args([
            "--diagnose",
            "https://example.org/",
            "http://archive.ubuntu.com/",
            "--log-level",
            "warn",
        ])
        .expect("custom diagnose");
        assert_eq!(
            custom.mode,
            RunMode::Diagnose(vec![
                "https://example.org/".to_owned(),
                "http://archive.ubuntu.com/".to_owned(),
            ])
        );
        assert_eq!(custom.overrides.log_level, Some(LogLevel::Warn));
    }

    #[test]
    fn parses_check_url_and_rejects_invalid_inputs() {
        let ok = parse_args(["--check-url", "https://github.com/"]).expect("check-url");
        assert_eq!(ok.mode, RunMode::CheckUrl("https://github.com/".to_owned()));

        assert!(parse_args(["--port", "0"]).is_err());
        assert!(parse_args(["--user-agent", "edge"]).is_err());
        assert!(parse_args(["--unknown"]).is_err());
        assert!(parse_args(["--check-url", "ftp://example.com"]).is_err());
        assert!(parse_args(["--check-url", "https://a.test/", "--diagnose"]).is_err());
    }

    #[test]
    fn parses_install_uninstall_and_status_subcommands() {
        let inst = parse_args([
            "install",
            "--install-dir",
            r"C:\Users\dev\Applications",
            "--port",
            "3129",
            "--user-agent",
            "curl",
            "--no-path",
            "--wsl-distro",
            "Ubuntu-26.04",
            "--wsl-networking-mode=consomme",
            "--no-restart-wsl",
            "--yes",
            "--dry-run",
            "--skip-diagnose",
        ])
        .expect("install");
        assert_eq!(inst.overrides.listen_port, Some(3129));
        assert_eq!(inst.overrides.user_agent_mode, Some(UserAgentMode::Curl));
        assert_eq!(
            inst.mode,
            RunMode::Install(InstallCliOptions {
                install_dir: Some(PathBuf::from(r"C:\Users\dev\Applications")),
                in_place: false,
                start_only: false,
                rollback_on_failure: false,
                no_path: true,
                no_env: false,
                no_wsl: false,
                wsl_distro: WslDistroTarget::Named("Ubuntu-26.04".to_owned()),
                wsl_networking_mode: WslNetworkingChoice::Consomme,
                restart_wsl: false,
                no_restart_wsl: true,
                yes: true,
                dry_run: true,
                skip_diagnose: true,
                verbose: false,
                user_agent_mode: Some(UserAgentMode::Curl),
            })
        );

        let start_only =
            parse_args(["install", "--start-only", "--yes", "--verbose"]).expect("start-only");
        assert_eq!(
            start_only.mode,
            RunMode::Install(InstallCliOptions {
                start_only: true,
                yes: true,
                verbose: true,
                ..InstallCliOptions::default()
            })
        );

        let msi_install = parse_args([
            "install",
            "--in-place",
            "--rollback-on-failure",
            "--yes",
            "--no-restart-wsl",
            "--skip-diagnose",
        ])
        .expect("msi install");
        assert_eq!(
            msi_install.mode,
            RunMode::Install(InstallCliOptions {
                in_place: true,
                rollback_on_failure: true,
                yes: true,
                no_restart_wsl: true,
                skip_diagnose: true,
                ..InstallCliOptions::default()
            })
        );

        let uninst = parse_args([
            "uninstall",
            "--keep-binary",
            "--no-restart-wsl",
            "-y",
            "--dry-run",
            "--verbose",
        ])
        .expect("uninstall");
        assert_eq!(
            uninst.mode,
            RunMode::Uninstall(UninstallCliOptions {
                keep_binary: true,
                stop_only: false,
                no_wsl: false,
                restart_wsl: false,
                no_restart_wsl: true,
                yes: true,
                dry_run: true,
                verbose: true,
            })
        );

        let st = parse_args(["status", "-p", "8118"]).expect("status");
        assert_eq!(st.mode, RunMode::Status { verbose: false });
        assert_eq!(st.overrides.listen_port, Some(8118));

        let st_v = parse_args(["status", "--verbose"]).expect("status verbose");
        assert_eq!(st_v.mode, RunMode::Status { verbose: true });

        // Conflicting and unsafe options are rejected cleanly.
        assert!(parse_args(["install", "--in-place", "--install-dir", r"C:\a"]).is_err());
        assert!(parse_args(["install", "--restart-wsl", "--no-restart-wsl"]).is_err());
        assert!(parse_args(["install", "--wsl-distro", "docker-desktop"]).is_err());
        assert!(parse_args(["install", "--allow-direct-off-vpn"]).is_err());
        assert!(parse_args(["install", "--user-agent", "bogus"]).is_err());
        assert!(parse_args(["uninstall", "--restart-wsl", "--no-restart-wsl"]).is_err());
        assert!(parse_args(["status", "--unknown"]).is_err());
    }
}
