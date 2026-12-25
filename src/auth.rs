use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinVerdict {
    Accepted,
    UnauthorizedChat,
    Invalid { remaining_attempts: u32 },
    LockedOut { retry_after_secs: u64 },
}

#[derive(Debug, Clone)]
struct FailureTracker {
    consecutive_failures: u32,
    locked_until: Option<Instant>,
}

/// Enforces Telegram chat_id allowlisting, constant-time PIN comparison,
/// and per-chat brute-force lockout.
#[derive(Debug, Clone)]
pub struct AuthGuard {
    allowed_chat_ids: HashSet<i64>,
    pin_digest: [u8; 32],
    has_pin: bool,
    max_failures: u32,
    lockout_duration: Duration,
    failures: HashMap<i64, FailureTracker>,
}

impl AuthGuard {
    pub const DEFAULT_MAX_FAILURES: u32 = 5;
    pub const DEFAULT_LOCKOUT_SECS: u64 = 900;

    pub fn new(allowed_chat_ids: impl IntoIterator<Item = i64>, master_pin: &str) -> Self {
        Self::with_limits(
            allowed_chat_ids,
            master_pin,
            Self::DEFAULT_MAX_FAILURES,
            Duration::from_secs(Self::DEFAULT_LOCKOUT_SECS),
        )
    }

    pub fn with_limits(
        allowed_chat_ids: impl IntoIterator<Item = i64>,
        master_pin: &str,
        max_failures: u32,
        lockout_duration: Duration,
    ) -> Self {
        let allowed = allowed_chat_ids
            .into_iter()
            .filter(|&id| id != 0)
            .collect::<HashSet<_>>();
        let has_pin = !master_pin.is_empty();
        let digest = sha256_bytes(master_pin.as_bytes());
        Self {
            allowed_chat_ids: allowed,
            pin_digest: digest,
            has_pin,
            max_failures: max_failures.max(1),
            lockout_duration,
            failures: HashMap::new(),
        }
    }

    pub fn is_chat_authorized(&self, chat_id: i64) -> bool {
        chat_id != 0 && self.allowed_chat_ids.contains(&chat_id)
    }

    pub fn verify_pin(&mut self, chat_id: i64, candidate: &str) -> PinVerdict {
        self.verify_pin_at(chat_id, candidate, Instant::now())
    }

    pub fn verify_pin_at(&mut self, chat_id: i64, candidate: &str, now: Instant) -> PinVerdict {
        if !self.is_chat_authorized(chat_id) {
            return PinVerdict::UnauthorizedChat;
        }

        if let Some(tracker) = self.failures.get_mut(&chat_id)
            && let Some(until) = tracker.locked_until
        {
            if now < until {
                let remaining = until.saturating_duration_since(now).as_secs().max(1);
                return PinVerdict::LockedOut {
                    retry_after_secs: remaining,
                };
            }
            // Lockout window elapsed: reset failure counter.
            tracker.consecutive_failures = 0;
            tracker.locked_until = None;
        }

        let candidate_digest = sha256_bytes(candidate.as_bytes());
        let matches = self.has_pin && bool::from(self.pin_digest.ct_eq(&candidate_digest));

        if matches {
            self.failures.remove(&chat_id);
            return PinVerdict::Accepted;
        }

        let tracker = self.failures.entry(chat_id).or_insert(FailureTracker {
            consecutive_failures: 0,
            locked_until: None,
        });
        tracker.consecutive_failures = tracker.consecutive_failures.saturating_add(1);

        if tracker.consecutive_failures >= self.max_failures {
            tracker.locked_until = Some(now + self.lockout_duration);
            PinVerdict::LockedOut {
                retry_after_secs: self.lockout_duration.as_secs().max(1),
            }
        } else {
            PinVerdict::Invalid {
                remaining_attempts: self.max_failures - tracker.consecutive_failures,
            }
        }
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unauthorized_chat_id_and_zero() {
        let mut guard = AuthGuard::new([1001, 0], "secret-pin-42");
        assert!(guard.is_chat_authorized(1001));
        assert!(!guard.is_chat_authorized(0));
        assert!(!guard.is_chat_authorized(9999));

        assert_eq!(
            guard.verify_pin(9999, "secret-pin-42"),
            PinVerdict::UnauthorizedChat
        );
    }

    #[test]
    fn empty_master_pin_always_fails_closed() {
        let mut guard = AuthGuard::new([1001], "");
        assert_eq!(
            guard.verify_pin(1001, ""),
            PinVerdict::Invalid {
                remaining_attempts: 4
            }
        );
    }

    #[test]
    fn locks_out_after_max_failed_pin_attempts_and_recovers_after_window() {
        let mut guard = AuthGuard::with_limits([1001], "correct-horse", 3, Duration::from_secs(60));
        let t0 = Instant::now();

        assert_eq!(
            guard.verify_pin_at(1001, "wrong1", t0),
            PinVerdict::Invalid {
                remaining_attempts: 2
            }
        );
        assert_eq!(
            guard.verify_pin_at(1001, "wrong2", t0 + Duration::from_secs(1)),
            PinVerdict::Invalid {
                remaining_attempts: 1
            }
        );
        assert_eq!(
            guard.verify_pin_at(1001, "wrong3", t0 + Duration::from_secs(2)),
            PinVerdict::LockedOut {
                retry_after_secs: 60
            }
        );
        // Even the correct PIN is blocked while locked out.
        assert!(matches!(
            guard.verify_pin_at(1001, "correct-horse", t0 + Duration::from_secs(10)),
            PinVerdict::LockedOut { .. }
        ));
        // After lockout elapses, correct PIN succeeds and clears failures.
        assert_eq!(
            guard.verify_pin_at(1001, "correct-horse", t0 + Duration::from_secs(65)),
            PinVerdict::Accepted
        );
    }
}
