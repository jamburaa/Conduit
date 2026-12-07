pub mod cache;
pub mod detector;
pub mod guard;
pub mod limbo;
pub mod ratelimit;

pub use cache::{BlacklistReason, ShieldCache};
pub use detector::{AttackDetector, AttackSnapshot, AttackTransition};
pub use guard::{InitialProbe, RawTcpGuard};
pub use limbo::{LimboOutcome, MicroLimbo};
pub use ratelimit::{ActiveConnectionPermit, RateLimitDecision, RateLimiter};

use conduit_core::{LimboMode, ShieldConfig};
use std::net::IpAddr;
use std::sync::Arc;

/// Unified coordinator for Conduit's built-in Anti-Bot, DDoS Shield, and Micro-Limbo.
pub struct ShieldEngine {
    config: Arc<ShieldConfig>,
    pub guard: RawTcpGuard,
    pub ratelimiter: RateLimiter,
    pub detector: AttackDetector,
    pub cache: ShieldCache,
    pub limbo: MicroLimbo,
}

impl ShieldEngine {
    pub fn new(config: Arc<ShieldConfig>) -> Self {
        let guard = RawTcpGuard::new(config.enabled);
        let ratelimiter = RateLimiter::new(Arc::clone(&config));
        let detector = AttackDetector::new(config.attack_threshold_cps, config.attack_cooldown);
        let cache = ShieldCache::new(config.verified_cache_minutes, config.blacklist_minutes);
        let limbo = MicroLimbo::new(Arc::clone(&config));

        Self {
            config,
            guard,
            ratelimiter,
            detector,
            cache,
            limbo,
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Determines whether an incoming login from `ip` for `username` must pass through
    /// the built-in Void Micro-Limbo before connecting to a backend server.
    pub fn requires_limbo_verification(&self, ip: IpAddr, username: &str) -> bool {
        if !self.config.enabled {
            return false;
        }

        if self.ratelimiter.is_whitelisted(ip) {
            return false;
        }

        match self.config.limbo_mode {
            LimboMode::Off => false,
            LimboMode::Always => !self.cache.is_player_verified(ip, username),
            LimboMode::Adaptive => {
                if !self.detector.is_under_attack() {
                    return false;
                }
                !self.cache.is_player_verified(ip, username)
            }
        }
    }

    /// Runs periodic background eviction for expired bans, verified entries, and rate windows.
    pub fn purge_expired(&self) {
        self.cache.purge_expired();
        self.ratelimiter.purge_stale();
    }
}
