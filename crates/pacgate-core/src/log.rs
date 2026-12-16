// SPDX-License-Identifier: Apache-2.0

//! Secret-free, UTC-timestamped structured logging (ANSSI LOG R3/R4 & secret redaction).

use std::fmt;
use std::io::Write;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::PolicyError;

/// Logging verbosity levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    /// Parses `error`, `warn`, `info`, or `debug` (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, PolicyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            _ => Err(PolicyError::InvalidConfigValue {
                field: "LogLevel",
                detail: format!("expected error|warn|info|debug, got '{raw}'"),
            }),
        }
    }

    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sink for redacted single-line log records.
pub trait LogSink: Send + Sync {
    fn write_line(&self, line: &str);
}

/// Redacted structured logger enforcing level filtering and UTC timestamps.
pub struct Logger {
    max_level: LogLevel,
    sink: Box<dyn LogSink>,
}

impl Logger {
    /// Creates a logger writing formatted lines to `sink` up to `max_level`.
    #[must_use]
    pub fn new(max_level: LogLevel, sink: Box<dyn LogSink>) -> Self {
        Self { max_level, sink }
    }

    /// Emits a structured log line if `level <= self.max_level`.
    pub fn log(&self, level: LogLevel, event: &str, fields: &[(&str, &str)]) {
        if level > self.max_level {
            return;
        }
        let ts = format_utc_now();
        let mut line = String::with_capacity(160);
        line.push_str(&ts);
        line.push_str(" level=");
        line.push_str(level.as_str());
        line.push_str(" event=");
        push_sanitized_value(&mut line, event);
        for (k, v) in fields {
            line.push(' ');
            line.push_str(k);
            line.push('=');
            push_sanitized_value(&mut line, v);
        }
        self.sink.write_line(&line);
    }
}

/// Logger sink writing to standard error.
pub struct StderrSink;

impl LogSink for StderrSink {
    fn write_line(&self, line: &str) {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
    }
}

/// In-memory logger sink used in tests to assert log redaction invariants.
#[derive(Default)]
pub struct MemorySink {
    lines: Mutex<Vec<String>>,
}

impl MemorySink {
    /// Returns a snapshot of all recorded log lines.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        match self.lines.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

impl LogSink for MemorySink {
    fn write_line(&self, line: &str) {
        match self.lines.lock() {
            Ok(mut guard) => guard.push(line.to_owned()),
            Err(poisoned) => poisoned.into_inner().push(line.to_owned()),
        }
    }
}

/// Redacts URL query strings, fragments, and `user:pass@` userinfo before logging.
///
/// Prevents leaking GitHub release SAS/JWT tokens or credentials in logs.
#[must_use]
pub fn redact_url_for_log(url: &str) -> String {
    let without_frag = url.split('#').next().unwrap_or(url);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);

    if let Some((scheme, rest)) = without_query.split_once("://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (
                rest.get(..idx).unwrap_or(rest),
                rest.get(idx..).unwrap_or(""),
            ),
            None => (rest, ""),
        };
        let host_only = match authority.rsplit_once('@') {
            Some((_, host_part)) => host_part,
            None => authority,
        };
        return format!("{scheme}://{host_only}{path}");
    }

    without_query.to_owned()
}

fn push_sanitized_value(out: &mut String, value: &str) {
    let needs_quotes = value.is_empty()
        || value
            .bytes()
            .any(|b| b <= 0x20 || b == b'"' || b == b'\\' || b == 0x7f);
    if !needs_quotes {
        out.push_str(value);
        return;
    }
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Formats current UTC time as `YYYY-MM-DDTHH:MM:SSZ` using pure stdlib arithmetic.
#[must_use]
pub fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_secs_utc(secs)
}

/// Converts UNIX epoch seconds into `YYYY-MM-DDTHH:MM:SSZ` (civil-from-days algorithm).
#[must_use]
pub fn format_unix_secs_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days.saturating_add(719_468);
    let era = if z >= 0 { z } else { z.saturating_sub(146_096) } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{LogLevel, LogSink, Logger, MemorySink, format_unix_secs_utc, redact_url_for_log};

    struct SharedSink(Arc<MemorySink>);

    impl LogSink for SharedSink {
        fn write_line(&self, line: &str) {
            self.0.write_line(line);
        }
    }

    #[test]
    fn redacts_query_strings_fragments_and_userinfo() {
        assert_eq!(
            redact_url_for_log(
                "https://objects.githubusercontent.com/release.tar.gz?jwt=secret_token&sig=xyz#frag"
            ),
            "https://objects.githubusercontent.com/release.tar.gz"
        );
        assert_eq!(
            redact_url_for_log("http://alice:supersecret@archive.ubuntu.com:80/ubuntu/pkg.deb?a=1"),
            "http://archive.ubuntu.com:80/ubuntu/pkg.deb"
        );
    }

    #[test]
    fn formats_utc_timestamps_accurately() {
        assert_eq!(format_unix_secs_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_secs_utc(1_797_355_510), "2026-12-15T17:25:10Z");
    }

    #[test]
    fn filters_levels_and_sanitizes_control_characters() {
        let mem = Arc::new(MemorySink::default());
        let logger = Logger::new(LogLevel::Info, Box::new(SharedSink(Arc::clone(&mem))));
        logger.log(LogLevel::Debug, "hidden", &[("k", "v")]);
        logger.log(
            LogLevel::Info,
            "proxy_request",
            &[("target", "github.com:443"), ("note", "line1\r\nfake=1")],
        );
        let lines = mem.lines();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("level=info event=proxy_request"));
        assert!(lines[0].contains("note=\"line1\\r\\nfake=1\""));
        assert!(!lines[0].contains('\n'));
    }
}
