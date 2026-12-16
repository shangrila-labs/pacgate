// SPDX-License-Identifier: Apache-2.0

//! Bounded TTL cache for forward-only DNS CNAME canonicalization (`dnsapi.dll`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::DnsError;
use crate::proxy_pin::{normalize_dns_name, parse_literal_ip};
use crate::traits::CnameResolver;

/// Outcome of canonicalizing an upstream proxy host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalHost {
    /// Upstream proxy was specified as a literal IPv4/IPv6 address (no DNS lookup, no SPN).
    LiteralIp(IpAddr),
    /// Canonical lowercase DNS hostname after walking forward `CNAME` records.
    DnsName(String),
}

#[derive(Debug, Clone)]
struct CacheEntry {
    canonical: String,
    inserted_at: Instant,
}

/// Forward-only DNS `CNAME` canonicalizer with bounded TTL cache and loop detection.
pub struct CnameCache<D: CnameResolver> {
    resolver: D,
    ttl: Duration,
    max_hops: usize,
    max_entries: usize,
    entries: Mutex<HashMap<String, CacheEntry>>,
}

impl<D: CnameResolver> CnameCache<D> {
    /// Creates a new bounded forward-CNAME cache.
    #[must_use]
    pub fn new(resolver: D, ttl: Duration, max_hops: usize, max_entries: usize) -> Self {
        Self {
            resolver,
            ttl,
            max_hops: max_hops.max(1),
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Resolves `raw_host` to either a literal IP (skipping DNS) or its forward-canonical
    /// DNS hostname (never performing reverse PTR lookups).
    pub fn canonicalize(&self, raw_host: &str) -> Result<CanonicalHost, DnsError> {
        if let Some(ip) = parse_literal_ip(raw_host) {
            return Ok(CanonicalHost::LiteralIp(ip));
        }

        let start = normalize_dns_name(raw_host)
            .ok_or_else(|| DnsError::InvalidHostname(raw_host.to_owned()))?;

        if let Some(cached) = self.lookup_cached(&start) {
            return Ok(CanonicalHost::DnsName(cached));
        }

        let canonical = self.walk_forward_cname(&start)?;
        self.insert_cached(start, canonical.clone());
        Ok(CanonicalHost::DnsName(canonical))
    }

    /// Clears all cached CNAME entries (invoked on network transitions / transport failures).
    pub fn invalidate_all(&self) {
        match self.entries.lock() {
            Ok(mut guard) => guard.clear(),
            Err(poisoned) => poisoned.into_inner().clear(),
        }
    }

    /// Exposes a reference to the underlying resolver (for diagnostics).
    #[must_use]
    pub fn resolver(&self) -> &D {
        &self.resolver
    }

    fn walk_forward_cname(&self, start: &str) -> Result<String, DnsError> {
        let mut current = start.to_owned();
        let mut visited: Vec<String> = vec![current.clone()];

        for _hop in 0..self.max_hops {
            match self.resolver.resolve_cname_step(&current)? {
                None => return Ok(current),
                Some(next_raw) => {
                    let next = normalize_dns_name(&next_raw)
                        .ok_or_else(|| DnsError::InvalidHostname(next_raw.clone()))?;
                    if visited.iter().any(|seen| seen == &next) {
                        return Err(DnsError::LoopDetected {
                            host: start.to_owned(),
                        });
                    }
                    visited.push(next.clone());
                    current = next;
                }
            }
        }

        // One final check to see whether the hop at `max_hops` is terminal or still aliases.
        match self.resolver.resolve_cname_step(&current)? {
            None => Ok(current),
            Some(next_raw) => {
                if let Some(next) = normalize_dns_name(&next_raw)
                    && visited.iter().any(|seen| seen == &next)
                {
                    return Err(DnsError::LoopDetected {
                        host: start.to_owned(),
                    });
                }
                Err(DnsError::MaxHopsExceeded {
                    host: start.to_owned(),
                    max_hops: self.max_hops,
                })
            }
        }
    }

    fn lookup_cached(&self, key: &str) -> Option<String> {
        let now = Instant::now();
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(entry) = guard.get(key) {
            if now.saturating_duration_since(entry.inserted_at) < self.ttl {
                return Some(entry.canonical.clone());
            }
            guard.remove(key);
        }
        None
    }

    fn insert_cached(&self, key: String, canonical: String) {
        let now = Instant::now();
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.len() >= self.max_entries && !guard.contains_key(&key) {
            guard.retain(|_, v| now.saturating_duration_since(v.inserted_at) < self.ttl);
            if guard.len() >= self.max_entries
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.inserted_at)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            key,
            CacheEntry {
                canonical,
                inserted_at: now,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::{CanonicalHost, CnameCache};
    use crate::error::DnsError;
    use crate::traits::CnameResolver;

    struct MockDns {
        records: HashMap<String, String>,
        queries: AtomicUsize,
    }

    impl MockDns {
        fn new(pairs: &[(&str, &str)]) -> Self {
            let mut records = HashMap::new();
            for (k, v) in pairs {
                records.insert((*k).to_ascii_lowercase(), (*v).to_owned());
            }
            Self {
                records,
                queries: AtomicUsize::new(0),
            }
        }
    }

    impl CnameResolver for MockDns {
        fn resolve_cname_step(&self, host: &str) -> Result<Option<String>, DnsError> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            Ok(self.records.get(&host.to_ascii_lowercase()).cloned())
        }
    }

    #[test]
    fn skips_dns_for_literal_ipv4_and_ipv6_proxies() {
        let dns = MockDns::new(&[]);
        let cache = CnameCache::new(dns, Duration::from_secs(60), 8, 64);
        let res = cache
            .canonicalize("161.48.11.181")
            .expect("literal IP succeeds");
        assert_eq!(
            res,
            CanonicalHost::LiteralIp(IpAddr::V4(Ipv4Addr::new(161, 48, 11, 181)))
        );
        assert_eq!(cache.resolver().queries.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn resolves_forward_cname_chain_and_caches_result() {
        let dns = MockDns::new(&[("http-pbind.proxyvip.alize", "http.proxyvip.alize.")]);
        let cache = CnameCache::new(dns, Duration::from_secs(60), 8, 64);

        let first = cache
            .canonicalize("HTTP-PBIND.proxyvip.alize")
            .expect("cname resolves");
        assert_eq!(
            first,
            CanonicalHost::DnsName("http.proxyvip.alize".to_owned())
        );
        assert_eq!(cache.resolver().queries.load(Ordering::SeqCst), 2);

        let second = cache
            .canonicalize("http-pbind.proxyvip.alize")
            .expect("cached hit");
        assert_eq!(second, first);
        assert_eq!(cache.resolver().queries.load(Ordering::SeqCst), 2);

        cache.invalidate_all();
        let _ = cache
            .canonicalize("http-pbind.proxyvip.alize")
            .expect("re-resolved after invalidate");
        assert_eq!(cache.resolver().queries.load(Ordering::SeqCst), 4);
    }

    #[test]
    fn detects_cname_loops_and_hop_limit() {
        let looping = MockDns::new(&[("a.alize", "b.alize"), ("b.alize", "a.alize")]);
        let cache = CnameCache::new(looping, Duration::from_secs(60), 8, 64);
        assert!(matches!(
            cache.canonicalize("a.alize"),
            Err(DnsError::LoopDetected { .. })
        ));

        let deep = MockDns::new(&[
            ("h0.alize", "h1.alize"),
            ("h1.alize", "h2.alize"),
            ("h2.alize", "h3.alize"),
        ]);
        let shallow_cache = CnameCache::new(deep, Duration::from_secs(60), 2, 64);
        assert!(matches!(
            shallow_cache.canonicalize("h0.alize"),
            Err(DnsError::MaxHopsExceeded { max_hops: 2, .. })
        ));
    }
}
