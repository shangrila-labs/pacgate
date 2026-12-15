// SPDX-License-Identifier: Apache-2.0

//! Scoped bidirectional raw TCP splice for HTTP `CONNECT` tunnels with clean half-close
//! propagation and shared-activity bidirectional idle timeout.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const RELAY_BUF_BYTES: usize = 16_384;
const MAX_POLL_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_POLL_TIMEOUT: Duration = Duration::from_millis(50);

/// Byte counters transferred across a `CONNECT` tunnel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunnelStats {
    pub bytes_client_to_upstream: u64,
    pub bytes_upstream_to_client: u64,
}

/// Splices `client` and `upstream` bidirectionally without TLS inspection or termination.
///
/// - Forwards any unread `client_leftover` / `upstream_leftover` bytes before spawning the
///   scoped relay threads so pipelined TLS ClientHello / ServerHello bytes are never lost.
/// - Tracks monotonic `last_activity_ms` shared across both directions so long unidirectional
///   downloads (e.g., OCI image layers) never trip false idle timeouts.
/// - Propagates TCP half-close (`Shutdown::Write`) cleanly on EOF in each direction.
pub fn splice_bidirectional(
    mut client: TcpStream,
    mut upstream: TcpStream,
    client_leftover: &[u8],
    upstream_leftover: &[u8],
    idle_timeout: Duration,
    shutdown: &AtomicBool,
) -> io::Result<TunnelStats> {
    let mut c2u_initial: u64 = 0;
    let mut u2c_initial: u64 = 0;

    if !client_leftover.is_empty() {
        upstream.write_all(client_leftover)?;
        c2u_initial = client_leftover.len() as u64;
    }
    if !upstream_leftover.is_empty() {
        client.write_all(upstream_leftover)?;
        u2c_initial = upstream_leftover.len() as u64;
    }

    let poll_timeout = idle_timeout.clamp(MIN_POLL_TIMEOUT, MAX_POLL_TIMEOUT);
    let _ = client.set_read_timeout(Some(poll_timeout));
    let _ = upstream.set_read_timeout(Some(poll_timeout));
    let _ = client.set_write_timeout(Some(idle_timeout));
    let _ = upstream.set_write_timeout(Some(idle_timeout));

    let client_writer = client.try_clone()?;
    let upstream_writer = upstream.try_clone()?;

    let started = Instant::now();
    let last_activity_ms = AtomicU64::new(0);
    let idle_limit_ms = u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX);

    let (c2u_res, u2c_res) = std::thread::scope(|scope| {
        let t_c2u = scope.spawn(|| {
            copy_one_way(
                client,
                upstream_writer,
                started,
                &last_activity_ms,
                idle_limit_ms,
                shutdown,
            )
        });
        let u2c = copy_one_way(
            upstream,
            client_writer,
            started,
            &last_activity_ms,
            idle_limit_ms,
            shutdown,
        );
        let c2u = match t_c2u.join() {
            Ok(res) => res,
            Err(_) => Err(io::Error::other("tunnel relay thread panicked")),
        };
        (c2u, u2c)
    });

    let c2u_bytes = c2u_res.unwrap_or(0);
    let u2c_bytes = u2c_res.unwrap_or(0);

    Ok(TunnelStats {
        bytes_client_to_upstream: c2u_initial.saturating_add(c2u_bytes),
        bytes_upstream_to_client: u2c_initial.saturating_add(u2c_bytes),
    })
}

fn copy_one_way(
    mut src: TcpStream,
    mut dst: TcpStream,
    started: Instant,
    last_activity_ms: &AtomicU64,
    idle_limit_ms: u64,
    shutdown: &AtomicBool,
) -> io::Result<u64> {
    let mut buf = [0u8; RELAY_BUF_BYTES];
    let mut total: u64 = 0;

    loop {
        if shutdown.load(Ordering::Relaxed) {
            let _ = dst.shutdown(Shutdown::Both);
            let _ = src.shutdown(Shutdown::Both);
            break;
        }

        match src.read(&mut buf) {
            Ok(0) => {
                // Clean peer EOF: propagate TCP half-close so peer finishes draining cleanly.
                let _ = dst.shutdown(Shutdown::Write);
                break;
            }
            Ok(n) => {
                let now_ms = elapsed_ms(started);
                last_activity_ms.store(now_ms, Ordering::Relaxed);
                let Some(slice) = buf.get(..n) else {
                    break;
                };
                dst.write_all(slice)?;
                total = total.saturating_add(n as u64);
                last_activity_ms.store(elapsed_ms(started), Ordering::Relaxed);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                let now_ms = elapsed_ms(started);
                let last = last_activity_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last) >= idle_limit_ms {
                    let _ = dst.shutdown(Shutdown::Both);
                    let _ = src.shutdown(Shutdown::Both);
                    break;
                }
            }
            Err(err) => {
                let _ = dst.shutdown(Shutdown::Write);
                return Err(err);
            }
        }
    }

    Ok(total)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use super::splice_bidirectional;

    #[test]
    fn propagates_half_close_and_leftover_bytes() {
        let client_listener = TcpListener::bind("127.0.0.1:0").expect("bind client side");
        let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream side");
        let client_addr = client_listener.local_addr().expect("client addr");
        let upstream_addr = upstream_listener.local_addr().expect("upstream addr");

        let client_thread = std::thread::spawn(move || {
            let mut s = TcpStream::connect(client_addr).expect("connect client");
            s.write_all(b"world").expect("write world");
            s.shutdown(Shutdown::Write).expect("client half-close");
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).expect("read echo");
            resp
        });

        let upstream_thread = std::thread::spawn(move || {
            let (mut s, _) = upstream_listener.accept().expect("accept upstream");
            let mut req = Vec::new();
            s.read_to_end(&mut req).expect("read req");
            assert_eq!(req, b"hello world");
            s.write_all(b"ack-after-half-close").expect("write ack");
            s.shutdown(Shutdown::Write).expect("upstream half-close");
        });

        let (client_srv, _) = client_listener.accept().expect("accept client");
        let upstream_cli = TcpStream::connect(upstream_addr).expect("connect upstream");
        let shutdown = AtomicBool::new(false);

        let stats = splice_bidirectional(
            client_srv,
            upstream_cli,
            b"hello ",
            b"pre-",
            Duration::from_secs(5),
            &shutdown,
        )
        .expect("splice ok");

        let resp = client_thread.join().expect("client join");
        upstream_thread.join().expect("upstream join");

        assert_eq!(resp, b"pre-ack-after-half-close");
        assert_eq!(stats.bytes_client_to_upstream, 11);
        assert_eq!(stats.bytes_upstream_to_client, 24);
    }

    #[test]
    fn enforces_idle_timeout_on_silent_tunnel() {
        let l1 = TcpListener::bind("127.0.0.1:0").expect("bind l1");
        let l2 = TcpListener::bind("127.0.0.1:0").expect("bind l2");
        let a1 = l1.local_addr().expect("a1");
        let a2 = l2.local_addr().expect("a2");

        let _hold1 = TcpStream::connect(a1).expect("c1");
        let (s1, _) = l1.accept().expect("s1");
        let c2 = TcpStream::connect(a2).expect("c2");
        let (_hold2, _) = l2.accept().expect("s2");

        let shutdown = AtomicBool::new(false);
        let stats = splice_bidirectional(s1, c2, &[], &[], Duration::from_millis(120), &shutdown)
            .expect("idle splice exits cleanly");
        assert_eq!(stats.bytes_client_to_upstream, 0);
        assert_eq!(stats.bytes_upstream_to_client, 0);
    }
}
