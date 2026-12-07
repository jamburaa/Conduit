use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// State transition emitted when the proxy enters or exits "Under Attack" mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttackTransition {
    /// Incoming login CPS crossed `attack_threshold_cps`.
    Started {
        current_cps: u32,
        threshold_cps: u32,
    },
    /// Traffic returned below threshold and the cooldown window elapsed.
    Mitigated { duration_seconds: u64 },
}

/// Point-in-time telemetry snapshot of the adaptive attack detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttackSnapshot {
    pub under_attack: bool,
    pub current_cps: u32,
    pub threshold_cps: u32,
    pub peak_cps: u32,
    pub cooldown_remaining_secs: u64,
}

/// Lock-free adaptive traffic spike detector.
///
/// Tracks login attempts per second across all worker threads and automatically
/// engages "Under Attack" mode when connection velocity exceeds the configured threshold.
pub struct AttackDetector {
    threshold_cps: u32,
    cooldown_seconds: u64,
    /// Packed `(unix_second << 32) | login_count_in_second`.
    cps_window: AtomicU64,
    under_attack: AtomicBool,
    attack_started_at: AtomicU64,
    attack_expires_at: AtomicU64,
    peak_cps: AtomicU32,
}

impl AttackDetector {
    pub fn new(threshold_cps: u32, cooldown_seconds: u64) -> Self {
        Self {
            threshold_cps: threshold_cps.max(1),
            cooldown_seconds: cooldown_seconds.max(1),
            cps_window: AtomicU64::new(0),
            under_attack: AtomicBool::new(false),
            attack_started_at: AtomicU64::new(0),
            attack_expires_at: AtomicU64::new(0),
            peak_cps: AtomicU32::new(0),
        }
    }

    /// Records a new login attempt and returns `Some(AttackTransition::Started)` if this
    /// connection triggered "Under Attack" mode.
    pub fn record_login_attempt(&self) -> Option<AttackTransition> {
        let now = current_unix_seconds();
        let current_cps = self.increment_window(now);

        // Update peak CPS observed during an active spike
        let mut prev_peak = self.peak_cps.load(Ordering::Relaxed);
        while current_cps > prev_peak {
            match self.peak_cps.compare_exchange_weak(
                prev_peak,
                current_cps,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev_peak = actual,
            }
        }

        if current_cps >= self.threshold_cps {
            let new_expiry = now.saturating_add(self.cooldown_seconds);
            self.attack_expires_at.store(new_expiry, Ordering::Release);

            if !self.under_attack.swap(true, Ordering::AcqRel) {
                self.attack_started_at.store(now, Ordering::Release);
                self.peak_cps.store(current_cps, Ordering::Release);
                return Some(AttackTransition::Started {
                    current_cps,
                    threshold_cps: self.threshold_cps,
                });
            }
        }

        None
    }

    /// Returns `true` if "Under Attack" mode is currently active.
    pub fn is_under_attack(&self) -> bool {
        if !self.under_attack.load(Ordering::Acquire) {
            return false;
        }

        let now = current_unix_seconds();
        let expires_at = self.attack_expires_at.load(Ordering::Acquire);
        if now >= expires_at {
            let _ = self.tick();
            return false;
        }

        true
    }

    /// Evaluates cooldown expiration and returns `Some(AttackTransition::Mitigated)` when
    /// an active attack finishes.
    pub fn tick(&self) -> Option<AttackTransition> {
        if !self.under_attack.load(Ordering::Acquire) {
            return None;
        }

        let now = current_unix_seconds();
        let expires_at = self.attack_expires_at.load(Ordering::Acquire);

        if now >= expires_at && self.under_attack.swap(false, Ordering::AcqRel) {
            let started = self.attack_started_at.load(Ordering::Acquire);
            let duration_seconds = now.saturating_sub(started);
            self.peak_cps.store(0, Ordering::Release);
            return Some(AttackTransition::Mitigated { duration_seconds });
        }

        None
    }

    /// Returns a consistent snapshot of current attack state and traffic metrics.
    pub fn snapshot(&self) -> AttackSnapshot {
        let now = current_unix_seconds();
        let under_attack = self.is_under_attack();

        let packed = self.cps_window.load(Ordering::Relaxed);
        let stored_sec = packed >> 32;
        let current_cps = if stored_sec == (now & 0xFFFF_FFFF) {
            (packed & 0xFFFF_FFFF) as u32
        } else {
            0
        };

        let cooldown_remaining_secs = if under_attack {
            self.attack_expires_at
                .load(Ordering::Acquire)
                .saturating_sub(now)
        } else {
            0
        };

        AttackSnapshot {
            under_attack,
            current_cps,
            threshold_cps: self.threshold_cps,
            peak_cps: self.peak_cps.load(Ordering::Relaxed),
            cooldown_remaining_secs,
        }
    }

    fn increment_window(&self, now_sec: u64) -> u32 {
        let sec_32 = now_sec & 0xFFFF_FFFF;
        loop {
            let current = self.cps_window.load(Ordering::Relaxed);
            let stored_sec = current >> 32;
            let stored_count = current & 0xFFFF_FFFF;

            let (next, new_count) = if stored_sec == sec_32 {
                let c = stored_count.saturating_add(1);
                ((sec_32 << 32) | c, c as u32)
            } else {
                ((sec_32 << 32) | 1, 1u32)
            };

            if self
                .cps_window
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return new_count;
            }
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

    #[test]
    fn triggers_attack_mode_when_threshold_reached() {
        let detector = AttackDetector::new(5, 30);
        assert!(!detector.is_under_attack());

        for i in 1..=4 {
            assert_eq!(detector.record_login_attempt(), None, "attempt {}", i);
            assert!(!detector.is_under_attack());
        }

        let transition = detector.record_login_attempt();
        assert_eq!(
            transition,
            Some(AttackTransition::Started {
                current_cps: 5,
                threshold_cps: 5
            })
        );
        assert!(detector.is_under_attack());
        assert_eq!(detector.snapshot().peak_cps, 5);
    }
}