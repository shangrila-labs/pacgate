// SPDX-License-Identifier: Apache-2.0

//! Windows console control handler (`SetConsoleCtrlHandler`) for clean shutdown on
//! `CTRL_C`, `CTRL_BREAK`, `CTRL_CLOSE`, `CTRL_LOGOFF`, and `CTRL_SHUTDOWN`.
//!
//! Wraps the FFI callback body in `std::panic::catch_unwind` (`ANSSI-PA-074` R16, R49)
//! so a Rust panic can never unwind across the Win32 ABI boundary.
//!
//! For `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, and `CTRL_SHUTDOWN_EVENT`, Windows
//! terminates the process as soon as the handler returns; this handler therefore waits
//! up to a bounded 4 seconds for [`notify_shutdown_complete`] before returning `TRUE`.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

#[cfg(windows)]
mod platform {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use crate::ffi::win::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        GetLastError, SetConsoleCtrlHandler,
    };

    /// Bounded wait for graceful server teardown before returning from close/logoff/shutdown
    /// events (kept under Windows' ~5-second console termination deadline).
    const CLOSE_SHUTDOWN_WAIT: Duration = Duration::from_secs(4);

    struct ShutdownSync {
        flag: Arc<AtomicBool>,
        done: Mutex<bool>,
        condvar: Condvar,
    }

    static SHUTDOWN_SYNC: OnceLock<ShutdownSync> = OnceLock::new();

    unsafe extern "system" fn console_ctrl_callback(ctrl_type: u32) -> i32 {
        let res = std::panic::catch_unwind(|| match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => {
                if let Some(sync) = SHUTDOWN_SYNC.get() {
                    sync.flag.store(true, Ordering::SeqCst);
                }
                1
            }
            CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
                if let Some(sync) = SHUTDOWN_SYNC.get() {
                    sync.flag.store(true, Ordering::SeqCst);
                    wait_for_shutdown_ack(sync, CLOSE_SHUTDOWN_WAIT);
                }
                1
            }
            _ => 0,
        });
        res.unwrap_or(0)
    }

    fn wait_for_shutdown_ack(sync: &ShutdownSync, max_wait: Duration) {
        let deadline = Instant::now() + max_wait;
        let mut guard = match sync.done.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        while !*guard {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            guard = match sync.condvar.wait_timeout(guard, remaining) {
                Ok((g, _)) => g,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    /// Registers a Windows console control handler flipping `shutdown` on termination signals.
    pub fn install_ctrl_handler(shutdown: Arc<AtomicBool>) -> Result<(), String> {
        let _ = SHUTDOWN_SYNC.set(ShutdownSync {
            flag: shutdown,
            done: Mutex::new(false),
            condvar: Condvar::new(),
        });
        // SAFETY: `console_ctrl_callback` has `extern "system"` ABI, catches any Rust unwind,
        // and only accesses the process-lifetime `SHUTDOWN_SYNC` state.
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_callback), 1) };
        if ok == 0 {
            // SAFETY: Reading last error immediately after Win32 failure.
            let code = unsafe { GetLastError() };
            return Err(format!("SetConsoleCtrlHandler failed (Win32 error {code})"));
        }
        Ok(())
    }

    /// Signals that graceful proxy shutdown has completed, releasing any waiting
    /// `CTRL_CLOSE` / `CTRL_LOGOFF` / `CTRL_SHUTDOWN` console handler callback.
    pub fn notify_shutdown_complete() {
        if let Some(sync) = SHUTDOWN_SYNC.get() {
            let mut guard = match sync.done.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            *guard = true;
            sync.condvar.notify_all();
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    /// No-op ctrl handler installation on non-Windows platforms.
    pub fn install_ctrl_handler(_shutdown: Arc<AtomicBool>) -> Result<(), String> {
        Ok(())
    }

    /// No-op shutdown acknowledgment on non-Windows platforms.
    pub fn notify_shutdown_complete() {}
}

/// Installs the platform shutdown signal handler wired to `shutdown`.
pub fn install_ctrl_handler(shutdown: Arc<AtomicBool>) -> Result<(), String> {
    platform::install_ctrl_handler(shutdown)
}

/// Marks graceful server teardown complete so `CTRL_CLOSE`/`CTRL_LOGOFF`/`CTRL_SHUTDOWN`
/// handlers can return cleanly to Windows.
pub fn notify_shutdown_complete() {
    platform::notify_shutdown_complete();
}
