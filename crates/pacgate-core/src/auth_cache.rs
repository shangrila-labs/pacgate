// SPDX-License-Identifier: Apache-2.0

//! Bounded in-memory cache tracking upstream DNS proxies observed to require Kerberos `407`
//! authentication, enabling reactive-then-cached preemptive `Proxy-Authorization: Negotiate`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::proxy_pin::{normalize_dns_name, parse_literal_ip};

const DEFAULT_AUTH_CACHE_TTL: Duration = Duration::from_secs(1_800);

/// Bounded cache of `(proxy_host, port)` pairs known to require Kerberos `Negotiate` auth.
pub struct AuthRequirementCache {
    max_entries: usize,
    ttl: Duration,
    entries: Mutex<HashMap<(String, u16), Instant>>,
}

impl AuthRequirementCache {
    /// Creates a new bounded auth-requirement cache.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            ttl: DEFAULT_AUTH_CACHE_TTL,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if `(host, port)` was recently observed challenging with `407 Negotiate`.
    ///
    /// Always returns `false` for literal IP proxies.
    #[must_use]
    pub fn requires_kerberos(&self, host: &str, port: u16) -> bool {
        if parse_literal_ip(host).is_some() {
            return false;
        }
        let Some(norm) = normalize_dns_name(host) else {
            return false;
        };
        let now = Instant::now();
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(&ts) = guard.get(&(norm.clone(), port)) {
            if now.saturating_duration_since(ts) < self.ttl {
                return true;
            }
            guard.remove(&(norm, port));
        }
        false
    }

    /// Records `(host, port)` as requiring preemptive Kerberos `Negotiate` authentication.
    ///
    /// Literal IP addresses are never cached.
    pub fn mark_requires_kerberos(&self, host: &str, port: u16) {
        if parse_literal_ip(host).is_some() {
            return;
        }
        let Some(norm) = normalize_dns_name(host) else {
            return;
        };
        let key = (norm, port);
        let now = Instant::now();
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() >= self.max_entries && !guard.contains_key(&key) {
            guard.retain(|_, ts| now.saturating_duration_since(*ts) < self.ttl);
            if guard.len() >= self.max_entries
                && let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(key, now);
    }

    /// Evicts a single proxy entry (e.g., after stale auth failure).
    pub fn evict(&self, host: &str, port: u16) {
        if let Some(norm) = normalize_dns_name(host) {
            match self.entries.lock() {
                Ok(mut g) => {
                    g.remove(&(norm, port));
                }
                Err(poisoned) => {
                    poisoned.into_inner().remove(&(norm, port));
                }
            }
        }
    }

    /// Clears all entries on network change / PAC refresh.
    pub fn invalidate_all(&self) {
        match self.entries.lock() {
            Ok(mut g) => g.clear(),
            Err(poisoned) => poisoned.into_inner().clear(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AuthRequirementCache;

    #[test]
    fn caches_dns_proxies_and_never_caches_literal_ips() {
        let cache = AuthRequirementCache::new(2);
        assert!(!cache.requires_kerberos("http-pbind.proxyvip.alize", 8080));

        cache.mark_requires_kerberos("HTTP-PBIND.proxyvip.alize.", 8080);
        assert!(cache.requires_kerberos("http-pbind.proxyvip.alize", 8080));
        assert!(!cache.requires_kerberos("http-pbind.proxyvip.alize", 3128));

        // Literal IP must never be cached.
        cache.mark_requires_kerberos("161.48.11.181", 8080);
        assert!(!cache.requires_kerberos("161.48.11.181", 8080));

        cache.invalidate_all();
        assert!(!cache.requires_kerberos("http-pbind.proxyvip.alize", 8080));
    }

    #[test]
    fn bounds_cache_capacity() {
        let cache = AuthRequirementCache::new(2);
        cache.mark_requires_kerberos("p1.corp.example", 8080);
        cache.mark_requires_kerberos("p2.corp.example", 8080);
        cache.mark_requires_kerberos("p3.corp.example", 8080);
        assert!(cache.requires_kerberos("p3.corp.example", 8080));
        // At least one older entry was evicted to stay bounded at 2.
        let count = [
            cache.requires_kerberos("p1.corp.example", 8080),
            cache.requires_kerberos("p2.corp.example", 8080),
            cache.requires_kerberos("p3.corp.example", 8080),
        ]
        .into_iter()
        .filter(|&v| v)
        .count();
        assert_eq!(count, 2);
    }
}
