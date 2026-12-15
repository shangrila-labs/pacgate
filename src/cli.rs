// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency CLI argument parser for `pacgate`.

use std::path::PathBuf;

use pacgate_core::log::LogLevel;
use pacgate_core::policy::CliOverrides;
use pacgate_core::proxy_pin::parse_proxy_pin_list;

/// Default generic probe URLs used by `--diagnose` when no URLs are passed on the command line.
pub const DEFAULT_DIAGNOSE_URLS: [&str; 3] = [
    "https://github.com/",
    "https://ghcr.io/",
    "https://archive.ubuntu.com/",
];

/// Selected CLI execution mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunMode {
    /// Run the loopback HTTP/HTTPS forward proxy daemon.
    Serve,
    /// Evaluate PAC, CNAME canonicalization, and optional proxy pinning for a single URL.
    CheckUrl(String),
    /// Run comprehensive diagnostics across one or more target URLs.
    Diagnose(Vec<String>),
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
    pacgate --check-url <URL> [OPTIONS]\n\
    pacgate --diagnose [URL...] [OPTIONS]\n\
\n\
OPTIONS:\n\
    -p, --port <1..65535>           Loopback TCP port on 127.0.0.1 (default: 3128)\n\
        --allowed-proxies <LIST>    Optional comma/semicolon-separated upstream proxy pins\n\
                                    (DNS suffixes like .corp.example and/or IP/CIDR entries;\n\
                                    empty by default to follow live Windows PAC verbatim)\n\
        --allow-direct-off-vpn      Route DIRECT when PAC is unreachable (rejected if locked\n\
                                    by HKLM\\SOFTWARE\\Policies\\pacgate)\n\
        --log-level <LEVEL>         Log verbosity: error, warn, info, debug (default: info)\n\
        --log-file <PATH>           Rotating log file path (default on Windows:\n\
                                    %LOCALAPPDATA%\\pacgate\\logs\\pacgate.log)\n\
        --no-log-file               Disable file logging\n\
        --log-stderr                Also emit redacted structured logs to stderr\n\
        --check-url <URL>           Evaluate PAC, CNAME, and proxy pinning for one URL\n\
        --diagnose [URL...]         Inspect HKLM policy, WinHTTP IE config, PAC, CNAME, and\n\
                                    Kerberos SSPI (Negotiate !ntlm + raw Kerberos)\n\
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
            let port = val
                .parse::<u16>()
                .map_err(|_| format!("invalid --port value '{val}' (expected 1..=65535)"))?;
            if port == 0 {
                return Err("invalid --port value '0' (expected 1..=65535)".to_owned());
            }
            overrides.listen_port = Some(port);
            continue;
        }

        if let Some(val) = take_option_value(&items, &mut i, "", "--allowed-proxies")? {
            let rules = parse_proxy_pin_list(&val).map_err(|e| e.to_string())?;
            overrides.allowed_proxies = Some(rules);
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
    use pacgate_core::log::LogLevel;

    use super::{DEFAULT_DIAGNOSE_URLS, RunMode, parse_args};

    #[test]
    fn parses_defaults_and_serve_flags() {
        let parsed = parse_args(["--port", "8118", "--allow-direct-off-vpn", "--log-stderr"])
            .expect("parse");
        assert_eq!(parsed.mode, RunMode::Serve);
        assert_eq!(parsed.overrides.listen_port, Some(8118));
        assert!(parsed.overrides.allow_direct_off_vpn);
        assert!(parsed.log_stderr);
    }

    #[test]
    fn parses_equals_syntax_and_allowed_proxies() {
        let parsed = parse_args([
            "--port=3129",
            "--allowed-proxies=.corp.example,10.0.0.0/8",
            "--log-level=debug",
            "--log-file=/tmp/pacgate.log",
        ])
        .expect("parse");
        assert_eq!(parsed.overrides.listen_port, Some(3129));
        assert_eq!(
            parsed.overrides.allowed_proxies.as_ref().map(Vec::len),
            Some(2)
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
        assert!(parse_args(["--unknown"]).is_err());
        assert!(parse_args(["--check-url", "ftp://example.com"]).is_err());
        assert!(parse_args(["--check-url", "https://a.test/", "--diagnose"]).is_err());
    }
}
