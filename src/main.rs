// SPDX-License-Identifier: Apache-2.0

//! `pacgate` console-subsystem binary entrypoint (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

mod cli;
mod diagnose;
mod logfile;
mod setup;
mod ui;

use std::io;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use pacgate_core::log::Logger;
use pacgate_core::policy::resolve_policy;
use pacgate_core::router::ProxyEngine;
use pacgate_core::server::ProxyServer;
use pacgate_core::traits::PolicyStore;
use pacgate_win32::{
    PLATFORM_NAME, WinDnsCnameResolver, WinHklmPolicyStore, WinHttpPacResolver,
    WinSspiKerberosAuth, WinUserEnvStore, install_ctrl_handler, watch_headless_parent_exit,
};

use crate::cli::{RunMode, parse_args, usage_text};
use crate::logfile::{
    CompositeSink, DEFAULT_MAX_BACKUPS, DEFAULT_MAX_LOG_BYTES, RotatingFileSink,
    default_log_file_path,
};
use crate::setup::{
    SetupContext, TcpLoopbackProbe, WinTaskScheduler, WinWslController, run_install,
    run_start_only, run_status_with_ui, run_uninstall,
};

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_args(&raw_args) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    match parsed.mode {
        RunMode::Help => {
            print!("{}", usage_text());
            return ExitCode::SUCCESS;
        }
        RunMode::Version => {
            println!(
                "{} {} ({PLATFORM_NAME})",
                pacgate_core::APP_NAME,
                env!("CARGO_PKG_VERSION")
            );
            return ExitCode::SUCCESS;
        }
        RunMode::Install(ref opts) if opts.start_only => {
            let ctx = match SetupContext::from_host_env() {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let fallback_port = WinHklmPolicyStore::new()
                .load_hklm_policy()
                .ok()
                .flatten()
                .and_then(|p| p.listen_port)
                .filter(|&p| p > 0)
                .unwrap_or(pacgate_core::policy::DEFAULT_LISTEN_PORT);
            let scheduler = WinTaskScheduler::new(ctx.state_dir.clone());
            let probe = TcpLoopbackProbe;
            let mut stdout = io::stdout().lock();
            return match run_start_only(
                opts.dry_run,
                fallback_port,
                &ctx,
                &scheduler,
                &probe,
                &mut stdout,
            ) {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        RunMode::Uninstall(ref opts) => {
            // Dispatch uninstall independently of HKLM runtime policy validation so a broken or
            // invalid GPO policy (e.g. MaxConnections=0) never traps users with stale proxy vars.
            let ctx = match SetupContext::from_host_env() {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let fallback_port = WinHklmPolicyStore::new()
                .load_hklm_policy()
                .ok()
                .flatten()
                .and_then(|p| p.listen_port)
                .filter(|&p| p > 0)
                .unwrap_or(pacgate_core::policy::DEFAULT_LISTEN_PORT);
            let env_store = WinUserEnvStore::new();
            let scheduler = WinTaskScheduler::new(ctx.state_dir.clone());
            let wsl = WinWslController::new();
            let probe = TcpLoopbackProbe;
            let mut stdin = io::stdin().lock();
            let mut stdout = io::stdout().lock();
            return match run_uninstall(
                opts,
                fallback_port,
                &ctx,
                &env_store,
                &scheduler,
                &wsl,
                &probe,
                &mut stdin,
                &mut stdout,
            ) {
                Ok(code) => code,
                Err(err) => {
                    if opts.verbose {
                        eprintln!("error: {err}");
                    } else {
                        ui::write_uninstall_error(
                            &mut io::stderr().lock(),
                            &err,
                            ui::UiLang::detect(),
                        );
                    }
                    ExitCode::FAILURE
                }
            };
        }
        RunMode::CheckUrl(_)
        | RunMode::Diagnose(_)
        | RunMode::Install(_)
        | RunMode::Status { .. }
        | RunMode::Serve => {}
    }

    let hklm = match WinHklmPolicyStore::new().load_hklm_policy() {
        Ok(policy) => policy,
        Err(err) => {
            eprintln!("fatal: {err}");
            return ExitCode::from(2);
        }
    };

    let cli_port_override = parsed.overrides.listen_port;
    let cli_user_agent_override = parsed.overrides.user_agent_mode;
    let mut resolved = match resolve_policy(hklm, parsed.overrides) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("fatal: {err}");
            return ExitCode::from(2);
        }
    };

    let pac = WinHttpPacResolver::new(resolved.config.wpad_enabled);
    let dns = WinDnsCnameResolver::new();

    match parsed.mode {
        RunMode::CheckUrl(ref url) => {
            let mut stdout = io::stdout().lock();
            return diagnose::run_check_url(url, &resolved, &pac, dns, &mut stdout);
        }
        RunMode::Diagnose(ref urls) => {
            if let Ok(ctx) = SetupContext::from_host_env()
                && let Ok(Some(manifest)) = setup::load_manifest_if_exists(&ctx.manifest_path())
            {
                diagnose::apply_installed_manifest_defaults(
                    &mut resolved,
                    &manifest,
                    cli_port_override,
                    cli_user_agent_override,
                );
            }
            let auth = WinSspiKerberosAuth::new();
            let mut stdout = io::stdout().lock();
            return diagnose::run_diagnose(
                urls,
                PLATFORM_NAME,
                &resolved,
                &pac,
                dns,
                &auth,
                &mut stdout,
            );
        }
        RunMode::Install(ref opts) => {
            let ctx = match SetupContext::from_host_env() {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let env_store = WinUserEnvStore::new();
            let scheduler = WinTaskScheduler::new(ctx.state_dir.clone());
            let wsl = WinWslController::new();
            let probe = TcpLoopbackProbe;
            let auth = WinSspiKerberosAuth::new();
            let mut stdin = io::stdin().lock();
            let mut stdout = io::stdout().lock();
            return match run_install(
                opts,
                &resolved,
                PLATFORM_NAME,
                &ctx,
                &env_store,
                &scheduler,
                &wsl,
                &probe,
                &pac,
                dns,
                &auth,
                &mut stdin,
                &mut stdout,
            ) {
                Ok(code) => code,
                Err(err) => {
                    if opts.verbose {
                        eprintln!("error: {err}");
                    } else {
                        ui::write_install_error(
                            &mut io::stderr().lock(),
                            &err,
                            ui::UiLang::detect(),
                        );
                    }
                    ExitCode::FAILURE
                }
            };
        }
        RunMode::Status { verbose } => {
            let ctx = match SetupContext::from_host_env() {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let env_store = WinUserEnvStore::new();
            let scheduler = WinTaskScheduler::new(ctx.state_dir.clone());
            let wsl = WinWslController::new();
            let probe = TcpLoopbackProbe;
            let mut stdout = io::stdout().lock();
            return match run_status_with_ui(
                &resolved,
                cli_port_override,
                &ctx,
                &env_store,
                &scheduler,
                &wsl,
                &probe,
                verbose,
                ui::UiLang::detect(),
                &mut stdout,
            ) {
                Ok(code) => code,
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        RunMode::Serve => {}
        RunMode::Help | RunMode::Version | RunMode::Uninstall(_) => return ExitCode::SUCCESS,
    }

    let log_path = if parsed.disable_log_file {
        None
    } else {
        parsed.log_file.or_else(default_log_file_path)
    };

    let file_sink = match log_path {
        Some(path) => {
            match RotatingFileSink::open(path, DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_BACKUPS) {
                Ok(sink) => Some(sink),
                Err(err) => {
                    eprintln!("warning: unable to open log file ({err}); falling back to stderr");
                    None
                }
            }
        }
        None => None,
    };

    let emit_stderr = parsed.log_stderr || file_sink.is_none();
    let sink = CompositeSink::new(file_sink, emit_stderr);
    let logger = Arc::new(Logger::new(resolved.config.log_level, Box::new(sink)));

    let shutdown = Arc::new(AtomicBool::new(false));
    if let Err(err) = install_ctrl_handler(Arc::clone(&shutdown)) {
        eprintln!("warning: {err}");
    }
    watch_headless_parent_exit(Arc::clone(&shutdown));

    let auth = WinSspiKerberosAuth::new();
    let engine = ProxyEngine::new(resolved.config, pac, dns, auth, logger, shutdown);
    let server = match ProxyServer::bind(engine) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("fatal: failed to start proxy listener: {err}");
            return ExitCode::FAILURE;
        }
    };

    let serve_res = server.serve();
    pacgate_win32::notify_shutdown_complete();
    if let Err(err) = serve_res {
        eprintln!("fatal: proxy server terminated with I/O error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    #[test]
    fn binary_version_is_non_empty() {
        assert!(!env!("CARGO_PKG_VERSION").is_empty());
        assert_eq!(pacgate_core::APP_NAME, "pacgate");
    }
}
