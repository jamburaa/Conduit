use conduit_core::ShieldConfig;
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::warn;

/// Outcome of a rate-limit evaluation for an incoming connection or ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Connection is within all global and per-IP thresholds.
    Allowed,
    /// Global connections-per-second ceiling reached across the entire proxy.
    GlobalCpsExceeded,
    /// Single IP exceeded the maximum concurrent active connections limit.
    IpConcurrentLimitExceeded,
    /// Single IP exceeded the per-second new connection burst limit.
    IpBurstExceeded,
    /// Single IP exceeded the 10-second server list ping limit.
    PingRateExceeded,
}

#[derive(Debug, Clone, Copy)]
struct IpRateState {
    active_connections: u32,
    conn_window_sec: u64,
    conns_in_sec: u32,
    ping_window_start: u64,
    pings_in_window: u32,
    last_seen_sec: u64,
}

/// RAII permit representing one active connection from `ip`.
///
/// Automatically decrements the per-IP concurrent connection counter when dropped.
pub struct ActiveConnectionPermit {
    ip: IpAddr,
    states: Arc<DashMap<IpAddr, IpRateState>>,
}

impl Drop for ActiveConnectionPermit {
    fn drop(&mut self) {
        let mut remove_entry = false;
        if let Some(mut entry) = self.states.get_mut(&self.ip) {
            entry.active_connections = entry.active_connections.saturating_sub(1);
            if entry.active_connections == 0
                && entry.conns_in_sec == 0
                && entry.pings_in_window == 0
            {
                remove_entry = true;
            }
        }
        if remove_entry {
            self.states
                .remove_if(&self.ip, |_, state| state.active_connections == 0);
        }
    }
}

/// High-throughput, sharded rate limiter for global CPS, per-IP concurrency, and ping floods.
pub struct RateLimiter {
    config: Arc<ShieldConfig>,
    /// Packed `(unix_second << 32) | count` for lock-free atomic global CPS tracking.
    global_cps_state: AtomicU64,
    ip_states: Arc<DashMap<IpAddr, IpRateState>>,
    whitelist: Vec<IpRange>,
}

impl RateLimiter {
    pub fn new(config: Arc<ShieldConfig>) -> Self {
        let mut whitelist = Vec::with_capacity(config.whitelist_ips.len());
        for raw in &config.whitelist_ips {
            match IpRange::parse(raw) {
                Some(range) => whitelist.push(range),
                None => warn!(
                    "Ignoring invalid IP/CIDR entry in shield.whitelist_ips: '{}'",
                    raw
                ),
            }
        }

        Self {
            config,
            global_cps_state: AtomicU64::new(0),
            ip_states: Arc::new(DashMap::new()),
            whitelist,
        }
    }

    /// Returns `true` if `ip` matches any configured IP or CIDR range in `whitelist_ips`.
    #[inline]
    pub fn is_whitelisted(&self, ip: IpAddr) -> bool {
        self.whitelist.iter().any(|range| range.contains(ip))
    }

    /// Acquires a concurrent connection slot for `ip` if within global and per-IP limits.
    pub fn try_acquire_connection(
        &self,
        ip: IpAddr,
    ) -> std::result::Result<ActiveConnectionPermit, RateLimitDecision> {
        let now = current_unix_seconds();

        if !self.config.enabled || self.is_whitelisted(ip) {
            self.increment_active_unrestricted(ip, now);
            return Ok(ActiveConnectionPermit {
                ip,
                states: Arc::clone(&self.ip_states),
            });
        }

        // 1. Check lock-free global CPS ceiling
        if self.config.global_max_cps > 0 && !self.try_increment_global_cps(now) {
            return Err(RateLimitDecision::GlobalCpsExceeded);
        }

        // 2. Check per-IP concurrent connections and per-second burst rate
        let max_concurrent = self.config.max_connections_per_ip.max(1);
        let max_burst_per_sec = max_concurrent.saturating_mul(2).max(4);

        let mut entry = self.ip_states.entry(ip).or_insert(IpRateState {
            active_connections: 0,
            conn_window_sec: now,
            conns_in_sec: 0,
            ping_window_start: now,
            pings_in_window: 0,
            last_seen_sec: now,
        });

        entry.last_seen_sec = now;

        if entry.conn_window_sec != now {
            entry.conn_window_sec = now;
            entry.conns_in_sec = 0;
        }

        if entry.active_connections >= max_concurrent {
            return Err(RateLimitDecision::IpConcurrentLimitExceeded);
        }

        if entry.conns_in_sec >= max_burst_per_sec {
            return Err(RateLimitDecision::IpBurstExceeded);
        }

        entry.active_connections += 1;
        entry.conns_in_sec += 1;

        Ok(ActiveConnectionPermit {
            ip,
            states: Arc::clone(&self.ip_states),
        })
    }

    /// Evaluates whether a server list status ping from `ip` is permitted within the 10-second window.
    pub fn check_ping(&self, ip: IpAddr) -> RateLimitDecision {
        if !self.config.enabled || self.is_whitelisted(ip) || self.config.max_pings_per_ip == 0 {
            return RateLimitDecision::Allowed;
        }

        let now = current_unix_seconds();
        let mut entry = self.ip_states.entry(ip).or_insert(IpRateState {
            active_connections: 0,
            conn_window_sec: now,
            conns_in_sec: 0,
            ping_window_start: now,
            pings_in_window: 0,
            last_seen_sec: now,
        });

        entry.last_seen_sec = now;

        if now.saturating_sub(entry.ping_window_start) >= 10 {
            entry.ping_window_start = now;
            entry.pings_in_window = 0;
        }

        if entry.pings_in_window >= self.config.max_pings_per_ip {
            return RateLimitDecision::PingRateExceeded;
        }

        entry.pings_in_window += 1;
        RateLimitDecision::Allowed
    }

    /// Evicts idle IP rate records older than 60 seconds with zero active connections.
    pub fn purge_stale(&self) {
        let cutoff = current_unix_seconds().saturating_sub(60);
        self.ip_states
            .retain(|_, state| state.active_connections > 0 || state.last_seen_sec >= cutoff);
    }

    fn increment_active_unrestricted(&self, ip: IpAddr, now: u64) {
        let mut entry = self.ip_states.entry(ip).or_insert(IpRateState {
            active_connections: 0,
            conn_window_sec: now,
            conns_in_sec: 0,
            ping_window_start: now,
            pings_in_window: 0,
            last_seen_sec: now,
        });
        entry.active_connections += 1;
        entry.last_seen_sec = now;
    }

    fn try_increment_global_cps(&self, now_sec: u64) -> bool {
        let sec_32 = now_sec & 0xFFFF_FFFF;
        let max_cps = self.config.global_max_cps as u64;

        loop {
            let current = self.global_cps_state.load(Ordering::Relaxed);
            let stored_sec = current >> 32;
            let stored_count = current & 0xFFFF_FFFF;

            let next = if stored_sec == sec_32 {
                if stored_count >= max_cps {
                    return false;
                }
                (sec_32 << 32) | (stored_count + 1)
            } else {
                (sec_32 << 32) | 1
            };

            if self
                .global_cps_state
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
        }
    }
}

/// Zero-dependency IPv4/IPv6 single address or CIDR subnet matcher.
#[derive(Debug, Clone, Copy)]
enum IpRange {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpRange {
    fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let prefix: u32 = prefix_part.parse().ok()?;
            match ip_part.parse::<IpAddr>().ok()? {
                IpAddr::V4(v4) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    Some(Self::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    Some(Self::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                    })
                }
                _ => None,
            }
        } else {
            match trimmed.parse::<IpAddr>().ok()? {
                IpAddr::V4(v4) => Some(Self::V4 {
                    network: u32::from(v4),
                    mask: u32::MAX,
                }),
                IpAddr::V6(v6) => Some(Self::V6 {
                    network: u128::from(v6),
                    mask: u128::MAX,
                }),
            }
        }
    }

    #[inline]
    fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

#[inline]
fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn enforces_concurrent_limit_and_releases_on_drop() {
        let mut cfg = ShieldConfig::default();
        cfg.max_connections_per_ip = 2;
        cfg.whitelist_ips.clear();

        let limiter = RateLimiter::new(Arc::new(cfg));
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));

        let permit1 = limiter.try_acquire_connection(ip).unwrap();
        let permit2 = limiter.try_acquire_connection(ip).unwrap();
        assert_eq!(
            limiter.try_acquire_connection(ip).err(),
            Some(RateLimitDecision::IpConcurrentLimitExceeded)
        );

        drop(permit1);
        let permit3 = limiter.try_acquire_connection(ip).unwrap();
        drop(permit2);
        drop(permit3);
    }

    #[test]
    fn supports_exact_and_cidr_whitelists() {
        let mut cfg = ShieldConfig::default();
        cfg.whitelist_ips = vec!["10.0.0.0/8".to_string(), "192.168.1.50".to_string()];
        let limiter = RateLimiter::new(Arc::new(cfg));

        assert!(limiter.is_whitelisted(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1))));
        assert!(limiter.is_whitelisted(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))));
        assert!(!limiter.is_whitelisted(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 51))));
    }
}
