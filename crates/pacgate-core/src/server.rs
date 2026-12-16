// SPDX-License-Identifier: Apache-2.0

//! Bounded loopback TCP listener with active connection slot capping and clean shutdown.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use crate::error::PacgateError;
use crate::log::LogLevel;
use crate::router::{ProxyEngine, write_error_response};
use crate::traits::{CnameResolver, KerberosAuth, PacResolver};

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(50);
const WORKER_STACK_BYTES: usize = 256 * 1024;

/// Loopback-only HTTP/HTTPS forward proxy server.
pub struct ProxyServer<
    P: PacResolver + 'static,
    D: CnameResolver + 'static,
    A: KerberosAuth + 'static,
> {
    listener: TcpListener,
    engine: Arc<ProxyEngine<P, D, A>>,
}

impl<P, D, A> ProxyServer<P, D, A>
where
    P: PacResolver + 'static,
    D: CnameResolver + 'static,
    A: KerberosAuth + 'static,
{
    /// Validates `engine.config()` (strictly loopback-only) and binds `127.0.0.1:<port>`.
    pub fn bind(engine: ProxyEngine<P, D, A>) -> Result<Self, PacgateError> {
        engine.config().validate()?;
        let addr = SocketAddr::new(engine.config().bind_addr, engine.config().port);
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            engine: Arc::new(engine),
        })
    }

    /// Wraps an already-bound loopback `TcpListener` (useful for ephemeral-port tests).
    pub fn from_listener(
        listener: TcpListener,
        engine: ProxyEngine<P, D, A>,
    ) -> Result<Self, PacgateError> {
        let local = listener.local_addr()?;
        if !local.ip().is_loopback() {
            return Err(crate::error::PolicyError::NonLoopbackBind(local.ip().to_string()).into());
        }
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            engine: Arc::new(engine),
        })
    }

    /// Returns the bound local socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Runs the accept loop until the engine's shutdown flag is set.
    pub fn serve(&self) -> io::Result<()> {
        let local_addr = self.listener.local_addr()?;
        let max_connections = self.engine.config().max_connections;
        let active = Arc::new(AtomicUsize::new(0));
        let next_conn_id = AtomicU64::new(1);

        self.engine.logger().log(
            LogLevel::Info,
            "server_started",
            &[
                ("listen", &local_addr.to_string()),
                ("off_vpn", self.engine.config().off_vpn_policy.as_str()),
                (
                    "pinned_proxies",
                    &self.engine.config().allowed_proxies.len().to_string(),
                ),
            ],
        );

        let shutdown = Arc::clone(self.engine.shutdown_flag());

        while !shutdown.load(Ordering::Relaxed) {
            match self.listener.accept() {
                Ok((mut stream, _peer)) => {
                    let Some(slot_guard) = ConnSlotGuard::try_acquire(&active, max_connections)
                    else {
                        let _ = stream.set_nonblocking(false);
                        let _ = write_error_response(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            Some("connection-limit-reached"),
                        );
                        let _ = std::io::Write::flush(&mut stream);
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        self.engine.logger().log(
                            LogLevel::Warn,
                            "connection_limit_reached",
                            &[("max_connections", &max_connections.to_string())],
                        );
                        continue;
                    };

                    if stream.set_nonblocking(false).is_err() {
                        drop(slot_guard);
                        continue;
                    }
                    let _ = stream.set_nodelay(true);

                    let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                    let engine = Arc::clone(&self.engine);

                    let spawn_res = std::thread::Builder::new()
                        .name(format!("pacgate-conn-{conn_id}"))
                        .stack_size(WORKER_STACK_BYTES)
                        .spawn(move || {
                            let _guard = slot_guard;
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                engine.handle_client(conn_id, stream);
                            }));
                        });

                    if spawn_res.is_err() {
                        self.engine.logger().log(
                            LogLevel::Error,
                            "worker_spawn_failed",
                            &[("conn", &conn_id.to_string())],
                        );
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    self.engine.logger().log(
                        LogLevel::Warn,
                        "accept_error",
                        &[("err", &err.to_string())],
                    );
                    std::thread::sleep(ACCEPT_POLL_INTERVAL);
                }
            }
        }

        self.engine
            .logger()
            .log(LogLevel::Info, "server_stopped", &[]);
        Ok(())
    }
}

/// RAII guard enforcing bounded concurrent connections (`ANSSI-PA-074 R24/R25`).
struct ConnSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl ConnSlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Acquire);
        loop {
            if current >= max {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnSlotGuard {
    // SAFETY/REVIEW (ANSSI-PA-074 R24/R25): Atomic decrement; infallible and cannot panic.
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}
