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

    use super::is_conhost_image_path;
    use crate::ffi::win::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        CloseHandle, CreateToolhelp32Snapshot, FileTime, GetCurrentProcess, GetCurrentProcessId,
        GetLastError, GetProcessTimes, INFINITE, INVALID_HANDLE_VALUE, KernelHandle, OpenProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, Process32FirstW, Process32NextW, ProcessEntry32W,
        QueryFullProcessImageNameW, SYNCHRONIZE, SetConsoleCtrlHandler, TH32CS_SNAPPROCESS,
        WAIT_OBJECT_0, WaitForSingleObject,
    };

    /// Bounded wait for graceful server teardown before returning from close/logoff/shutdown
    /// events (kept under Windows' ~5-second console termination deadline).
    const CLOSE_SHUTDOWN_WAIT: Duration = Duration::from_secs(4);
    const MAX_PROCESS_SCAN: usize = 65_536;
    const WATCHER_STACK_BYTES: usize = 64 * 1024;

    /// RAII guard for an owned Win32 kernel `HANDLE` (`ANSSI-PA-074 R46`).
    struct OwnedHandle {
        handle: KernelHandle,
    }

    // SAFETY: Win32 process handles are process-wide kernel object handles safe to transfer
    // across threads and close via `CloseHandle` on the receiving thread.
    unsafe impl Send for OwnedHandle {}

    impl OwnedHandle {
        fn new(handle: KernelHandle) -> Option<Self> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self { handle })
            }
        }

        fn wait_for_exit(&self) -> bool {
            // SAFETY: `self.handle` is a valid owned process handle with `SYNCHRONIZE` access.
            unsafe { WaitForSingleObject(self.handle, INFINITE) == WAIT_OBJECT_0 }
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: `self.handle` is a valid owned Win32 handle closed exactly once.
                let _ = unsafe { CloseHandle(self.handle) };
                self.handle = std::ptr::null_mut();
            }
        }
    }

    fn filetime_to_u64(ft: FileTime) -> u64 {
        (u64::from(ft.dw_high_date_time) << 32) | u64::from(ft.dw_low_date_time)
    }

    fn process_creation_time(handle: KernelHandle) -> Option<u64> {
        let mut created = FileTime::default();
        let mut exited = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: `handle` is open with `PROCESS_QUERY_LIMITED_INFORMATION` (or is the current
        // process pseudo-handle) and all four out-pointers are valid stack structs.
        let ok =
            unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) };
        if ok == 0 {
            None
        } else {
            Some(filetime_to_u64(created))
        }
    }

    fn query_process_image_path(handle: KernelHandle) -> Option<String> {
        let mut buf = [0u16; 1024];
        let mut len = u32::try_from(buf.len()).ok()?;
        // SAFETY: `handle` is open with `PROCESS_QUERY_LIMITED_INFORMATION`, `buf` holds `len`
        // writable UTF-16 code units, and `QueryFullProcessImageNameW` writes at most `len - 1`
        // units plus NUL.
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        if ok == 0 {
            return None;
        }
        let actual = usize::try_from(len).ok()?.min(buf.len());
        Some(String::from_utf16_lossy(buf.get(..actual)?))
    }

    fn find_parent_pid(my_pid: u32) -> Option<u32> {
        // SAFETY: `TH32CS_SNAPPROCESS` with `th32_process_id = 0` takes a system process snapshot.
        let snapshot =
            OwnedHandle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) })?;
        let mut entry = ProcessEntry32W {
            dw_size: u32::try_from(std::mem::size_of::<ProcessEntry32W>()).ok()?,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0u16; 260],
        };

        // SAFETY: `snapshot.handle` is valid and `entry.dw_size` equals `size_of::<ProcessEntry32W>()`.
        let mut has_entry = unsafe { Process32FirstW(snapshot.handle, &mut entry) } != 0;
        let mut scanned = 0usize;
        while has_entry && scanned < MAX_PROCESS_SCAN {
            if entry.th32_process_id == my_pid {
                let ppid = entry.th32_parent_process_id;
                return (ppid != 0 && ppid != my_pid).then_some(ppid);
            }
            scanned = scanned.saturating_add(1);
            // SAFETY: `snapshot.handle` remains open and `entry` is properly initialized.
            has_entry = unsafe { Process32NextW(snapshot.handle, &mut entry) } != 0;
        }
        None
    }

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

    /// When `pacgate` is launched under `conhost.exe --headless` (Windows Scheduled Task),
    /// Task Scheduler's `schtasks /End` / `Stop-ScheduledTask` terminates `conhost.exe` without
    /// forwarding a console control event to its child. Watching the verified parent `conhost.exe`
    /// handle via a kernel-blocked `WaitForSingleObject` thread ensures `pacgate` shuts down
    /// cleanly and releases its loopback port and executable file lock immediately.
    pub fn watch_headless_parent_exit(shutdown: Arc<AtomicBool>) {
        // SAFETY: `GetCurrentProcessId` and `GetCurrentProcess` have no preconditions.
        let my_pid = unsafe { GetCurrentProcessId() };
        let Some(parent_pid) = find_parent_pid(my_pid) else {
            return;
        };
        // SAFETY: `OpenProcess` requests minimum rights (`SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`).
        let Some(parent) = OwnedHandle::new(unsafe {
            OpenProcess(
                SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                parent_pid,
            )
        }) else {
            return;
        };

        // Guard against PID reuse: parent must have started no later than the current process.
        // SAFETY: `GetCurrentProcess` returns the valid current-process pseudo-handle.
        let my_created = process_creation_time(unsafe { GetCurrentProcess() });
        let parent_created = process_creation_time(parent.handle);
        if let (Some(mine), Some(theirs)) = (my_created, parent_created)
            && theirs > mine
        {
            return;
        }

        // Only supervise when directly spawned by `conhost.exe` (as with `conhost.exe --headless`).
        let Some(parent_image) = query_process_image_path(parent.handle) else {
            return;
        };
        if !is_conhost_image_path(&parent_image) {
            return;
        }

        let _ = std::thread::Builder::new()
            .name("pacgate-parent-watch".to_owned())
            .stack_size(WATCHER_STACK_BYTES)
            .spawn(move || {
                if parent.wait_for_exit() {
                    shutdown.store(true, Ordering::SeqCst);
                }
            });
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

    /// No-op headless parent watcher on non-Windows platforms.
    pub fn watch_headless_parent_exit(_shutdown: Arc<AtomicBool>) {}
}

/// Returns `true` when `path` refers to Windows `conhost.exe` (case-insensitive).
#[cfg(any(windows, test))]
pub(crate) fn is_conhost_image_path(path: &str) -> bool {
    let trimmed = path.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower == "conhost.exe" || lower.ends_with("\\conhost.exe") || lower.ends_with("/conhost.exe")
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

/// Starts a zero-polling watcher that flips `shutdown` if a parent `conhost.exe` exits.
pub fn watch_headless_parent_exit(shutdown: Arc<AtomicBool>) {
    platform::watch_headless_parent_exit(shutdown);
}

#[cfg(test)]
mod tests {
    use super::is_conhost_image_path;

    #[test]
    fn matches_only_conhost_executable_paths() {
        assert!(is_conhost_image_path(r"C:\Windows\System32\conhost.exe"));
        assert!(is_conhost_image_path(r"D:\WINDOWS\SYSTEM32\CONHOST.EXE"));
        assert!(is_conhost_image_path("conhost.exe"));
        assert!(!is_conhost_image_path(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        ));
        assert!(!is_conhost_image_path(r"C:\Tools\myconhost.exe"));
        assert!(!is_conhost_image_path(""));
    }
}
