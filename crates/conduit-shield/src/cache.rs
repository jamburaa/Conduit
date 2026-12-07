use dashmap::DashMap;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Reason an IP address was placed into the temporary in-memory blacklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlacklistReason {
    MalformedPacket,
    RateLimitAbuse,
    LimboVerificationFailed,
    ProtocolViolation,
    Manual,
}

impl fmt::Display for BlacklistReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedPacket => write!(f, "malformed packet"),
            Self::RateLimitAbuse => write!(f, "rate limit abuse"),
            Self::LimboVerificationFailed => write!(f, "failed verification"),
            Self::ProtocolViolation => write!(f, "protocol violation"),
            Self::Manual => write!(f, "manual block"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BlacklistEntry {
    expires_at: Instant,
    reason: BlacklistReason,
}

/// Concurrent in-memory store for trusted verified players and temporary IP bans.
pub struct ShieldCache {
    verified_ttl: Duration,
    blacklist_ttl: Duration,
    verified_players: DashMap<(IpAddr, String), Instant>,
    blacklisted_ips: DashMap<IpAddr, BlacklistEntry>,
}

impl ShieldCache {
    pub fn new(verified_cache_minutes: u64, blacklist_minutes: u64) -> Self {
        Self {
            verified_ttl: Duration::from_secs(verified_cache_minutes.saturating_mul(60)),
            blacklist_ttl: Duration::from_secs(blacklist_minutes.saturating_mul(60)),
            verified_players: DashMap::new(),
            blacklisted_ips: DashMap::new(),
        }
    }

    /// Returns `Some(BlacklistReason)` if `ip` is currently banned in memory.
    pub fn is_blacklisted(&self, ip: IpAddr) -> Option<BlacklistReason> {
        let now = Instant::now();
        if let Some(entry) = self.blacklisted_ips.get(&ip) {
            if now < entry.expires_at {
                return Some(entry.reason);
            }
        } else {
            return None;
        }

        // Entry expired; clean it up lazily
        self.blacklisted_ips
            .remove_if(&ip, |_, entry| Instant::now() >= entry.expires_at);
        None
    }

    /// Adds `ip` to the temporary in-memory blacklist for the configured duration.
    pub fn blacklist_ip(&self, ip: IpAddr, reason: BlacklistReason) {
        if self.blacklist_ttl.is_zero() {
            return;
        }
        let expires_at = Instant::now() + self.blacklist_ttl;
        self.blacklisted_ips
            .insert(ip, BlacklistEntry { expires_at, reason });
    }

    /// Removes an IP address from the blacklist immediately.
    pub fn unblacklist_ip(&self, ip: IpAddr) -> bool {
        self.blacklisted_ips.remove(&ip).is_some()
    }

    /// Returns `true` if `(ip, username)` has already passed verification and the cache entry is valid.
    pub fn is_player_verified(&self, ip: IpAddr, username: &str) -> bool {
        if self.verified_ttl.is_zero() {
            return false;
        }

        let key = (ip, username.to_ascii_lowercase());
        let now = Instant::now();

        if let Some(expires_at) = self.verified_players.get(&key) {
            if now < *expires_at {
                return true;
            }
        } else {
            return false;
        }

        self.verified_players
            .remove_if(&key, |_, exp| Instant::now() >= *exp);
        false
    }

    /// Marks `(ip, username)` as verified so subsequent logins bypass Micro-Limbo.
    pub fn mark_player_verified(&self, ip: IpAddr, username: &str) {
        if self.verified_ttl.is_zero() {
            return;
        }
        let key = (ip, username.to_ascii_lowercase());
        let expires_at = Instant::now() + self.verified_ttl;
        self.verified_players.insert(key, expires_at);
    }

    /// Purges all expired verified player records and expired IP bans.
    pub fn purge_expired(&self) {
        let now = Instant::now();
        self.verified_players.retain(|_, exp| now < *exp);
        self.blacklisted_ips.retain(|_, entry| now < entry.expires_at);
    }

    /// Returns `(verified_player_count, blacklisted_ip_count)`.
    pub fn counts(&self) -> (usize, usize) {
        (self.verified_players.len(), self.blacklisted_ips.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn caches_verified_players_case_insensitively() {
        let cache = ShieldCache::new(60, 30);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));

        assert!(!cache.is_player_verified(ip, "Abdullah"));
        cache.mark_player_verified(ip, "Abdullah");

        assert!(cache.is_player_verified(ip, "abdullah"));
        assert!(cache.is_player_verified(ip, "ABDULLAH"));
        assert!(!cache.is_player_verified(ip, "OtherUser"));
    }

    #[test]
    fn blacklists_and_unblacklists_ips() {
        let cache = ShieldCache::new(60, 30);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88));

        assert_eq!(cache.is_blacklisted(ip), None);
        cache.blacklist_ip(ip, BlacklistReason::LimboVerificationFailed);
        assert_eq!(
            cache.is_blacklisted(ip),
            Some(BlacklistReason::LimboVerificationFailed)
        );

        assert!(cache.unblacklist_ip(ip));
        assert_eq!(cache.is_blacklisted(ip), None);
    }
}