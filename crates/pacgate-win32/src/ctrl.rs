// SPDX-License-Identifier: Apache-2.0

//! Windows console control handler (`SetConsoleCtrlHandler`) for clean shutdown on
//! `CTRL_C`, `CTRL_BREAK`, `CTRL_CLOSE`, `CTRL_LOGOFF`, and `CTRL_SHUTDOWN`.
//!
//! Wraps the FFI callback body in `std::panic::catch_unwind` (`ANSSI-PA-074` R16, R49)
//! so a Rust panic can never unwind across the Win32 ABI boundary.

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

#[cfg(windows)]
mod platform {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, OnceLock};

    use crate::ffi::win::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        GetLastError, SetConsoleCtrlHandler,
    };

    static SHUTDOWN_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

    unsafe extern "system" fn console_ctrl_callback(ctrl_type: u32) -> i32 {
        let res = std::panic::catch_unwind(|| match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT
            | CTRL_SHUTDOWN_EVENT => {
                if let Some(flag) = SHUTDOWN_FLAG.get() {
                    flag.store(true, Ordering::SeqCst);
                }
                1
            }
            _ => 0,
        });
        res.unwrap_or(0)
    }

    /// Registers a Windows console control handler flipping `shutdown` on termination signals.
    pub fn install_ctrl_handler(shutdown: Arc<AtomicBool>) -> Result<(), String> {
        let _ = SHUTDOWN_FLAG.set(shutdown);
        // SAFETY: `console_ctrl_callback` has `extern "system"` ABI, catches any Rust unwind,
        // and only performs lock-free atomic operations on `SHUTDOWN_FLAG`.
        let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_callback), 1) };
        if ok == 0 {
            // SAFETY: Reading last error immediately after Win32 failure.
            let code = unsafe { GetLastError() };
            return Err(format!("SetConsoleCtrlHandler failed (Win32 error {code})"));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    /// No-op ctrl handler installation on non-Windows platforms.
    pub fn install_ctrl_handler(_shutdown: Arc<AtomicBool>) -> Result<(), String> {
        Ok(())
    }
}

/// Installs the platform shutdown signal handler wired to `shutdown`.
pub fn install_ctrl_handler(shutdown: Arc<AtomicBool>) -> Result<(), String> {
    platform::install_ctrl_handler(shutdown)
}
