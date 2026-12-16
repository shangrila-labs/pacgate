// SPDX-License-Identifier: Apache-2.0

//! Bounded rotating file log sink (`%LOCALAPPDATA%\pacgate\logs\pacgate.log` on Windows).
//!
//! Disk I/O errors are handled non-fatally so transient filesystem issues never abort
//! active proxy tunnels.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use pacgate_core::log::{LogSink, StderrSink};

/// Default rotation threshold per log file (5 MiB).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
/// Default number of rotated historical backups (`pacgate.log.1` .. `.3`).
pub const DEFAULT_MAX_BACKUPS: usize = 3;

/// Returns `%LOCALAPPDATA%\pacgate\logs\pacgate.log` on Windows (when `LOCALAPPDATA` is set).
#[cfg(windows)]
#[must_use]
pub fn default_log_file_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| {
        PathBuf::from(base)
            .join("pacgate")
            .join("logs")
            .join("pacgate.log")
    })
}

/// Returns `None` on non-Windows platforms unless `--log-file` is explicitly requested.
#[cfg(not(windows))]
#[must_use]
pub fn default_log_file_path() -> Option<PathBuf> {
    None
}

/// Size-bounded rotating UTF-8 line sink implementing [`LogSink`].
pub struct RotatingFileSink {
    path: PathBuf,
    max_bytes: u64,
    max_backups: usize,
    guard: Mutex<()>,
}

impl RotatingFileSink {
    /// Creates a rotating log sink at `path`, ensuring parent directories exist.
    pub fn open(path: PathBuf, max_bytes: u64, max_backups: usize) -> std::io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        // Verify we can open/create the target file at startup.
        let _ = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            max_bytes: max_bytes.max(1024),
            max_backups,
            guard: Mutex::new(()),
        })
    }

    fn rotate_if_needed(&self, incoming_bytes: u64) {
        let current_len = fs::metadata(&self.path).map_or(0, |m| m.len());
        if current_len.saturating_add(incoming_bytes) <= self.max_bytes {
            return;
        }
        if self.max_backups == 0 {
            let _ = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path);
            return;
        }

        // Shift backups downward: .(N-1) -> .N, ..., .1 -> .2, base -> .1
        for idx in (1..self.max_backups).rev() {
            let src = rotated_path(&self.path, idx);
            let dst = rotated_path(&self.path, idx.saturating_add(1));
            if src.exists() {
                let _ = fs::remove_file(&dst);
                let _ = fs::rename(&src, &dst);
            }
        }
        let first_backup = rotated_path(&self.path, 1);
        let _ = fs::remove_file(&first_backup);
        let _ = fs::rename(&self.path, &first_backup);
    }
}

impl LogSink for RotatingFileSink {
    fn write_line(&self, line: &str) {
        let _lock = match self.guard.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let bytes_needed = (line.len() as u64).saturating_add(1);
        self.rotate_if_needed(bytes_needed);
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Composite sink fanning out redacted log lines to an optional file sink and/or stderr.
pub struct CompositeSink {
    file: Option<RotatingFileSink>,
    stderr: Option<StderrSink>,
}

impl CompositeSink {
    #[must_use]
    pub fn new(file: Option<RotatingFileSink>, to_stderr: bool) -> Self {
        Self {
            file,
            stderr: to_stderr.then_some(StderrSink),
        }
    }
}

impl LogSink for CompositeSink {
    fn write_line(&self, line: &str) {
        if let Some(ref f) = self.file {
            f.write_line(line);
        }
        if let Some(ref s) = self.stderr {
            s.write_line(line);
        }
    }
}

fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use pacgate_core::log::LogSink;

    use super::{RotatingFileSink, rotated_path};

    #[test]
    fn rotates_log_files_across_bounded_backups() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("pacgate-log-test-{nonce}"));
        let log_path = dir.join("nested").join("pacgate.log");

        let sink = RotatingFileSink::open(log_path.clone(), 1024, 2).expect("open rotating sink");
        let payload = "X".repeat(400);
        for _ in 0..10 {
            sink.write_line(&payload);
        }

        assert!(log_path.exists());
        assert!(rotated_path(&log_path, 1).exists());
        assert!(rotated_path(&log_path, 2).exists());
        assert!(!rotated_path(&log_path, 3).exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
