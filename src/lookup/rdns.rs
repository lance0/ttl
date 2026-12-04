use anyhow::Result;
use hickory_resolver::config::{GOOGLE, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::{Resolver, TokioResolver};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

use super::sanitize_display;
use crate::trace::receiver::SessionMap;

/// DNS cache entry
struct CacheEntry {
    hostname: Option<String>,
    cached_at: Instant,
}

/// DNS lookup worker with caching
pub struct DnsLookup {
    resolver: TokioResolver,
    cache: RwLock<HashMap<IpAddr, CacheEntry>>,
    cache_ttl: Duration,
}

impl DnsLookup {
    pub async fn new() -> Result<Self> {
        let (lookup, notice) = Self::new_with_notice()?;
        if let Some(notice) = notice {
            eprintln!("Warning: {notice}");
        }
        Ok(lookup)
    }

    fn new_with_notice() -> Result<(Self, Option<&'static str>)> {
        // Try system DNS config first, fall back to Google DNS if unavailable.
        // Report the fallback to the caller so the live TUI can show it without
        // writing over the terminal.
        let (resolver, notice) = match Resolver::builder_tokio().and_then(|b| b.build()) {
            Ok(r) => (r, None),
            Err(_) => (
                Resolver::builder_with_config(
                    ResolverConfig::udp_and_tcp(&GOOGLE),
                    TokioRuntimeProvider::default(),
                )
                .build()?,
                Some("System DNS unavailable; using Google DNS (8.8.8.8)"),
            ),
        };

        Ok((
            Self {
                resolver,
                cache: RwLock::new(HashMap::new()),
                cache_ttl: Duration::from_secs(3600), // 1 hour
            },
            notice,
        ))
    }

    /// A fresh cached miss must not consume a worker batch slot.
    fn needs_lookup(&self, ip: IpAddr) -> bool {
        !self.cache.read().get(&ip).is_some_and(|entry| {
            entry.hostname.is_none() && entry.cached_at.elapsed() < self.cache_ttl
        })
    }

    /// Restore fresh names in one pass before starting the bounded resolver worker.
    fn restore_cached_names(&self, sessions: &SessionMap) {
        for state in sessions.read().values() {
            let mut session = state.write();
            let cache = self.cache.read();
            for hop in &mut session.hops {
                for (ip, stats) in &mut hop.responders {
                    if stats.hostname.is_none()
                        && let Some(entry) = cache.get(ip)
                        && entry.cached_at.elapsed() < self.cache_ttl
                        && let Some(hostname) = &entry.hostname
                    {
                        stats.hostname = Some(hostname.clone());
                    }
                }
            }
        }
    }

    /// Lookup reverse DNS for an IP, using cache
    pub async fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        // Check cache first
        {
            let cache = self.cache.read();
            if let Some(entry) = cache.get(&ip)
                && entry.cached_at.elapsed() < self.cache_ttl
            {
                return entry.hostname.clone();
            }
        }

        // Perform lookup
        let hostname = match self.resolver.reverse_lookup(ip).await {
            Ok(lookup) => lookup
                .answers()
                .iter()
                .find_map(|record| match &record.data {
                    RData::PTR(name) => {
                        let s = name.to_string();
                        // Remove trailing dot and sanitize for safe display
                        // (PTR records can contain malicious control sequences)
                        Some(sanitize_display(s.trim_end_matches('.')))
                    }
                    _ => None,
                }),
            Err(_) => None,
        };

        // Cache result
        {
            let mut cache = self.cache.write();
            cache.insert(
                ip,
                CacheEntry {
                    hostname: hostname.clone(),
                    cached_at: Instant::now(),
                },
            );
            // Evict stale/overflow entries to keep the cache bounded.
            super::prune_cache(
                &mut cache,
                self.cache_ttl,
                |e| e.cached_at,
                |e, ttl| e.cached_at.elapsed() >= ttl,
            );
        }

        hostname
    }
}

/// Controls the reverse-DNS worker for one live TUI run. The resolver and its
/// cache are reused across toggles, but no worker runs while disabled.
pub(crate) struct LiveDns {
    lookup: Option<Arc<DnsLookup>>,
    worker: Option<(CancellationToken, tokio::task::JoinHandle<()>)>,
}

impl LiveDns {
    pub(crate) fn new() -> Self {
        Self {
            lookup: None,
            worker: None,
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.worker.is_some()
    }

    /// The optional notice describes the resolver fallback on first startup.
    pub(crate) fn start(
        &mut self,
        sessions: &SessionMap,
        cancel: &CancellationToken,
    ) -> Result<Option<&'static str>> {
        if self.enabled() {
            return Ok(None);
        }
        let (dns, notice) = if let Some(dns) = &self.lookup {
            dns.restore_cached_names(sessions);
            (Arc::clone(dns), None)
        } else {
            let (dns, notice) = DnsLookup::new_with_notice()?;
            let dns = Arc::new(dns);
            self.lookup = Some(Arc::clone(&dns));
            (dns, notice)
        };
        let worker_cancel = cancel.child_token();
        let worker = tokio::spawn(run_dns_worker(dns, sessions.clone(), worker_cancel.clone()));
        self.worker = Some((worker_cancel, worker));
        Ok(notice)
    }

    pub(crate) async fn stop(&mut self) -> Result<()> {
        if let Some((cancel, worker)) = self.worker.take() {
            cancel.cancel();
            worker.await?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn abort_worker(&self) {
        self.worker.as_ref().unwrap().1.abort();
    }

    pub(crate) async fn disable(&mut self, sessions: &SessionMap) -> Result<()> {
        // Join before clearing names so a batch that was already completing
        // cannot repopulate them after the toggle.
        let stopped = self.stop().await;
        for state in sessions.read().values() {
            for hop in &mut state.write().hops {
                for stats in hop.responders.values_mut() {
                    stats.hostname = None;
                }
            }
        }
        stopped
    }
}

impl Drop for LiveDns {
    fn drop(&mut self) {
        if let Some((cancel, _)) = &self.worker {
            cancel.cancel();
        }
    }
}

/// Maximum concurrent DNS lookups
const MAX_CONCURRENT_LOOKUPS: usize = 10;

/// Background DNS lookup worker that updates session state (multi-target)
pub async fn run_dns_worker(dns: Arc<DnsLookup>, sessions: SessionMap, cancel: CancellationToken) {
    let mut interval = tokio::time::interval(Duration::from_millis(500));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                break;
            }
            _ = interval.tick() => {
                let batch = super::collect_lookup_batch(&sessions, MAX_CONCURRENT_LOOKUPS,
                    |stats| stats.hostname.is_none(), |ip| dns.needs_lookup(ip));

                if batch.is_empty() {
                    continue;
                }

                // Spawn concurrent lookups
                let futures: Vec<_> = batch
                    .iter()
                    .map(|&ip| {
                        let dns = dns.clone();
                        async move { (ip, dns.reverse_lookup(ip).await) }
                    })
                    .collect();

                // Wait for all lookups to complete
                let Some(results) = cancel.run_until_cancelled(futures::future::join_all(futures)).await else {
                    break;
                };

                // Update all sessions with results
                let sessions = sessions.read();
                for (ip, hostname) in results {
                    if let Some(hostname) = hostname {
                        for state in sessions.values() {
                            let mut session = state.write();
                            for hop in &mut session.hops {
                                if let Some(stats) = hop.responders.get_mut(&ip) {
                                    stats.hostname = Some(hostname.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_dns_leaves_numeric_hops_while_off_and_restores_cached_names() {
        use crate::state::SessionLock;

        let sessions = super::super::tests::unenriched_sessions();
        let second = sessions.read().values().next().unwrap().read().clone();
        sessions.write().insert(
            "203.0.113.2".parse().unwrap(),
            Arc::new(SessionLock::new(second)),
        );
        let lookup = Arc::new(DnsLookup::new().await.unwrap());
        for n in 1..=20 {
            lookup.cache.write().insert(
                format!("10.0.0.{n}").parse().unwrap(),
                CacheEntry {
                    hostname: Some("router.example.test".into()),
                    cached_at: Instant::now(),
                },
            );
        }

        let cancel = CancellationToken::new();
        let mut live = LiveDns {
            lookup: Some(lookup.clone()),
            worker: None,
        };
        let all_named = || {
            sessions.read().values().all(|state| {
                state.read().hops.iter().take(20).all(|hop| {
                    hop.primary_stats().unwrap().hostname.as_deref() == Some("router.example.test")
                })
            })
        };
        let _ = live.start(&sessions, &cancel).unwrap();
        assert!(all_named());
        live.disable(&sessions).await.unwrap();
        assert!(!live.enabled());
        assert!(
            !cancel.is_cancelled(),
            "disabling DNS must not stop probing"
        );
        for state in sessions.read().values() {
            for hop in state.read().hops.iter().take(20) {
                assert!(hop.primary_stats().unwrap().hostname.is_none());
                assert_eq!(hop.sent, 1);
            }
        }

        let _ = live.start(&sessions, &cancel).unwrap();
        assert!(Arc::ptr_eq(live.lookup.as_ref().unwrap(), &lookup));
        assert!(
            all_named(),
            "all cached names should be restored before the worker gets a turn"
        );
        live.stop().await.unwrap();
    }

    #[tokio::test]
    async fn live_dns_restore_skips_expired_and_negative_cache_entries() {
        let sessions = super::super::tests::unenriched_sessions();
        let lookup = DnsLookup::new().await.unwrap();
        let now = Instant::now();
        for (address, hostname, cached_at) in [
            ("10.0.0.1", Some("fresh.example.test"), now),
            (
                "10.0.0.2",
                Some("expired.example.test"),
                now - lookup.cache_ttl,
            ),
            ("10.0.0.3", None, now),
        ] {
            lookup.cache.write().insert(
                address.parse().unwrap(),
                CacheEntry {
                    hostname: hostname.map(str::to_owned),
                    cached_at,
                },
            );
        }
        lookup.restore_cached_names(&sessions);

        let state = sessions.read().values().next().unwrap().clone();
        let session = state.read();
        let name = |ttl| {
            session
                .hop(ttl)
                .unwrap()
                .primary_stats()
                .unwrap()
                .hostname
                .as_deref()
        };
        assert_eq!(name(1), Some("fresh.example.test"));
        assert_eq!(name(2), None);
        assert_eq!(name(3), None);
    }

    #[tokio::test]
    async fn live_dns_joins_worker_before_clearing_names() {
        let sessions = super::super::tests::unenriched_sessions();
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let worker_sessions = sessions.clone();
        let worker = tokio::spawn(async move {
            worker_cancel.cancelled().await;
            // Simulate a result that was already completing at cancellation.
            let state = worker_sessions.read().values().next().unwrap().clone();
            let mut session = state.write();
            let hop = session.hop_mut(1).unwrap();
            hop.responders.values_mut().next().unwrap().hostname = Some("late.example.test".into());
        });
        let mut live = LiveDns {
            lookup: None,
            worker: Some((cancel, worker)),
        };

        live.disable(&sessions).await.unwrap();
        let state = sessions.read().values().next().unwrap().clone();
        assert!(
            state
                .read()
                .hop(1)
                .unwrap()
                .primary_stats()
                .unwrap()
                .hostname
                .is_none()
        );
    }

    #[tokio::test]
    async fn negative_results_do_not_starve_later_hops() {
        let lookup = Arc::new(DnsLookup::new().await.unwrap());
        for n in 1..=20 {
            let ip = format!("10.0.0.{n}").parse().unwrap();
            let value = if n <= 10 {
                None
            } else {
                Some("router.example.test".to_string())
            };
            lookup.cache.write().insert(
                ip,
                CacheEntry {
                    hostname: value,
                    cached_at: Instant::now(),
                },
            );
        }
        let sessions = super::super::tests::unenriched_sessions();
        let cancel = CancellationToken::new();
        super::super::tests::assert_worker_progress(
            sessions.clone(),
            run_dns_worker(lookup, sessions.clone(), cancel.clone()),
            cancel,
            |stats| stats.hostname.is_some(),
        )
        .await;
    }
}
