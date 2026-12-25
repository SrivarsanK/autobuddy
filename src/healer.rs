use crate::config::HealerConfig;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Command;

static UNIT_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9@_.:-]{0,127}$")
        .expect("static systemd unit regex must compile")
});

/// Validates a systemd unit name strictly to prevent option injection or shell characters.
pub fn is_valid_unit_name(name: &str) -> bool {
    !name.contains("..") && UNIT_NAME_RE.is_match(name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecOutcome {
    Success,
    Failed { code: Option<i32>, stderr: String },
    TimedOut,
    SpawnError(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnitState {
    Active,
    Inactive,
    Unknown(String),
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstraction over systemd operations so healing logic can be tested deterministically.
pub trait ServiceExecutor: Send + Sync {
    fn restart_unit<'a>(&'a self, unit: &'a str, timeout: Duration) -> BoxFuture<'a, ExecOutcome>;
    fn unit_state<'a>(&'a self, unit: &'a str, timeout: Duration) -> BoxFuture<'a, UnitState>;
}

/// Real async systemd executor using `tokio::process::Command` with zero shell invocation.
#[derive(Debug, Default, Clone)]
pub struct SystemctlExecutor;

impl ServiceExecutor for SystemctlExecutor {
    fn restart_unit<'a>(&'a self, unit: &'a str, timeout: Duration) -> BoxFuture<'a, ExecOutcome> {
        Box::pin(async move {
            let fut = Command::new("systemctl")
                .args(["restart", "--", unit])
                .kill_on_drop(true)
                .output();
            match tokio::time::timeout(timeout, fut).await {
                Ok(Ok(out)) if out.status.success() => ExecOutcome::Success,
                Ok(Ok(out)) => ExecOutcome::Failed {
                    code: out.status.code(),
                    stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                },
                Ok(Err(err)) => ExecOutcome::SpawnError(err.to_string()),
                Err(_) => ExecOutcome::TimedOut,
            }
        })
    }

    fn unit_state<'a>(&'a self, unit: &'a str, timeout: Duration) -> BoxFuture<'a, UnitState> {
        Box::pin(async move {
            let fut = Command::new("systemctl")
                .args(["is-active", "--quiet", "--", unit])
                .kill_on_drop(true)
                .status();
            match tokio::time::timeout(timeout, fut).await {
                Ok(Ok(status)) => match status.code() {
                    Some(0) => UnitState::Active,
                    // systemctl is-active returns 3 (inactive/failed) or 4 (unknown unit).
                    Some(3) | Some(4) => UnitState::Inactive,
                    other => UnitState::Unknown(format!("systemctl is-active exit code {other:?}")),
                },
                Ok(Err(err)) => UnitState::Unknown(format!("systemctl spawn error: {err}")),
                Err(_) => UnitState::Unknown(format!(
                    "systemctl is-active timed out after {}s",
                    timeout.as_secs()
                )),
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealOutcome {
    DeniedInvalidUnitName,
    DeniedNotAllowlisted,
    CoolingDown {
        retry_after_secs: u64,
    },
    CircuitBreakerOpen {
        attempts_in_window: u32,
        max_restarts: u32,
        retry_after_secs: u64,
    },
    RestartedVerified {
        attempt: u32,
    },
    RestartedUnstable {
        attempt: u32,
    },
    RestartFailed {
        attempt: u32,
        detail: String,
    },
    StatePersistFailed {
        detail: String,
    },
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedHealerState {
    #[serde(default)]
    units: BTreeMap<String, UnitHistory>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct UnitHistory {
    #[serde(default)]
    attempts_unix: Vec<u64>,
    #[serde(default)]
    next_allowed_unix: u64,
    #[serde(default)]
    circuit_open_until_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealPermit {
    pub unit: String,
    pub attempt: u32,
    pub timeout: Duration,
    pub verify_delay: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealAdmission {
    Granted(HealPermit),
    Rejected(HealOutcome),
}

/// Allowlisted, non-blocking self-healer with exponential backoff, circuit breaker,
/// and optional atomic state persistence across daemon restarts.
pub struct Healer<E: ServiceExecutor = SystemctlExecutor> {
    config: HealerConfig,
    allowed_units: HashSet<String>,
    state: PersistedHealerState,
    state_load_error: Option<String>,
    executor: Arc<E>,
}

impl Healer<SystemctlExecutor> {
    pub fn new(config: HealerConfig) -> Self {
        Self::with_executor(config, SystemctlExecutor)
    }
}

impl<E: ServiceExecutor> Healer<E> {
    pub fn with_executor(config: HealerConfig, executor: E) -> Self {
        let allowed_units = config
            .allowed_heal_units
            .iter()
            .filter(|u| is_valid_unit_name(u))
            .cloned()
            .collect();
        let (state, state_load_error) = match config.state_path.as_deref() {
            Some(path) => match load_state(path) {
                Ok(loaded) => (loaded, None),
                Err(err) => {
                    tracing::error!(
                        path = %path.display(),
                        error = %err,
                        "Failed to load healer state file; failing closed to protect circuit breaker"
                    );
                    (PersistedHealerState::default(), Some(err))
                }
            },
            None => (PersistedHealerState::default(), None),
        };

        Self {
            config,
            allowed_units,
            state,
            state_load_error,
            executor: Arc::new(executor),
        }
    }

    pub fn executor(&self) -> Arc<E> {
        Arc::clone(&self.executor)
    }

    pub fn command_timeout(&self) -> Duration {
        Duration::from_secs(self.config.command_timeout_secs)
    }

    pub fn is_unit_allowed(&self, unit: &str) -> bool {
        is_valid_unit_name(unit) && self.allowed_units.contains(unit)
    }

    pub fn auto_heal_enabled(&self) -> bool {
        self.config.auto_heal
    }

    /// Returns remaining seconds until the next restart attempt for `unit` is permitted
    /// (at least 1s so deferred auto-heal timers always wake after backoff expiry).
    pub fn remaining_backoff_secs(&self, unit: &str) -> u64 {
        let now = current_unix_secs();
        self.state
            .units
            .get(unit)
            .map(|history| history.next_allowed_unix.saturating_sub(now).max(1))
            .unwrap_or(1)
    }

    /// Evaluates allowlist, backoff cooldown, and circuit breaker without blocking I/O.
    /// Records the attempt and persists cooldown state before returning `HealAdmission::Granted`.
    pub fn admit_heal(&mut self, unit: &str) -> HealAdmission {
        self.admit_heal_at(unit, current_unix_secs())
    }

    pub fn admit_heal_at(&mut self, unit: &str, now_unix: u64) -> HealAdmission {
        if !is_valid_unit_name(unit) {
            return HealAdmission::Rejected(HealOutcome::DeniedInvalidUnitName);
        }
        if !self.allowed_units.contains(unit) {
            return HealAdmission::Rejected(HealOutcome::DeniedNotAllowlisted);
        }
        if let Some(ref detail) = self.state_load_error {
            return HealAdmission::Rejected(HealOutcome::StatePersistFailed {
                detail: detail.clone(),
            });
        }

        let window_start = now_unix.saturating_sub(self.config.window_secs);
        let prev_history = self.state.units.get(unit).cloned();
        let history = self.state.units.entry(unit.to_string()).or_default();
        history.attempts_unix.retain(|&ts| ts >= window_start);

        if history.circuit_open_until_unix > now_unix {
            return HealAdmission::Rejected(HealOutcome::CircuitBreakerOpen {
                attempts_in_window: history.attempts_unix.len() as u32,
                max_restarts: self.config.max_restarts,
                retry_after_secs: history.circuit_open_until_unix - now_unix,
            });
        }

        if history.attempts_unix.len() as u32 >= self.config.max_restarts {
            let earliest = history.attempts_unix.first().copied().unwrap_or(now_unix);
            let open_until = earliest
                .saturating_add(self.config.window_secs)
                .max(now_unix + 1);
            history.circuit_open_until_unix = open_until;
            let retry_after_secs = open_until - now_unix;
            let attempts_in_window = history.attempts_unix.len() as u32;
            if let Err(err) = self.persist_state() {
                tracing::warn!(unit = %unit, error = %err, "Failed to persist open circuit breaker state");
            }
            return HealAdmission::Rejected(HealOutcome::CircuitBreakerOpen {
                attempts_in_window,
                max_restarts: self.config.max_restarts,
                retry_after_secs,
            });
        }

        if history.next_allowed_unix > now_unix {
            return HealAdmission::Rejected(HealOutcome::CoolingDown {
                retry_after_secs: history.next_allowed_unix - now_unix,
            });
        }

        // Record attempt and compute exponential backoff before executing.
        history.attempts_unix.push(now_unix);
        let attempt = history.attempts_unix.len() as u32;
        let shift = attempt.saturating_sub(1).min(16);
        let backoff = self
            .config
            .base_backoff_secs
            .saturating_mul(1u64 << shift)
            .min(self.config.max_backoff_secs);
        history.next_allowed_unix = now_unix.saturating_add(backoff);

        if let Err(detail) = self.persist_state() {
            // Roll back in-memory mutation so a failed write never leaks a phantom attempt.
            match prev_history {
                Some(prev) => {
                    self.state.units.insert(unit.to_string(), prev);
                }
                None => {
                    self.state.units.remove(unit);
                }
            }
            return HealAdmission::Rejected(HealOutcome::StatePersistFailed { detail });
        }

        HealAdmission::Granted(HealPermit {
            unit: unit.to_string(),
            attempt,
            timeout: Duration::from_secs(self.config.command_timeout_secs),
            verify_delay: Duration::from_secs(self.config.verify_delay_secs),
        })
    }

    pub async fn heal(&mut self, unit: &str) -> HealOutcome {
        self.heal_at(unit, current_unix_secs()).await
    }

    pub async fn heal_at(&mut self, unit: &str, now_unix: u64) -> HealOutcome {
        match self.admit_heal_at(unit, now_unix) {
            HealAdmission::Rejected(outcome) => outcome,
            HealAdmission::Granted(permit) => execute_permit(self.executor.as_ref(), permit).await,
        }
    }

    fn persist_state(&self) -> Result<(), String> {
        let Some(path) = &self.config.state_path else {
            return Ok(());
        };
        save_state(path, &self.state).map_err(|err| {
            tracing::error!(
                path = %path.display(),
                error = %err,
                "Failed to persist healer cooldown state"
            );
            err.to_string()
        })
    }
}

/// Runs an admitted restart and post-restart stability check without holding the healer mutex.
pub async fn execute_permit<E: ServiceExecutor>(executor: &E, permit: HealPermit) -> HealOutcome {
    match executor.restart_unit(&permit.unit, permit.timeout).await {
        ExecOutcome::Success => {
            if !permit.verify_delay.is_zero() {
                tokio::time::sleep(permit.verify_delay).await;
            }
            match executor.unit_state(&permit.unit, permit.timeout).await {
                UnitState::Active => HealOutcome::RestartedVerified {
                    attempt: permit.attempt,
                },
                UnitState::Inactive | UnitState::Unknown(_) => HealOutcome::RestartedUnstable {
                    attempt: permit.attempt,
                },
            }
        }
        ExecOutcome::Failed { code, stderr } => {
            let detail = if stderr.is_empty() {
                format!("exit code {code:?}")
            } else {
                format!("exit code {code:?}: {stderr}")
            };
            HealOutcome::RestartFailed {
                attempt: permit.attempt,
                detail,
            }
        }
        ExecOutcome::TimedOut => HealOutcome::RestartFailed {
            attempt: permit.attempt,
            detail: format!("timed out after {}s", permit.timeout.as_secs()),
        },
        ExecOutcome::SpawnError(err) => HealOutcome::RestartFailed {
            attempt: permit.attempt,
            detail: err,
        },
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_state(path: &Path) -> Result<PersistedHealerState, String> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(PersistedHealerState::default());
        }
        Err(err) => return Err(format!("unable to read {}: {err}", path.display())),
    };
    toml::from_str(&content)
        .map_err(|err| format!("corrupt healer state {}: {err}", path.display()))
}

fn save_state(path: &Path, state: &PersistedHealerState) -> anyhow::Result<()> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    let body = toml::to_string_pretty(state)?;
    tmp.write_all(body.as_bytes())?;
    tmp.flush()?;
    tmp.persist(path)?;
    Ok(())
}

/// Exposes a public state path helper so callers can check persistence cleanly.
pub fn default_state_path(config_path: &Path) -> PathBuf {
    let parent = match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    parent.join("autobuddy.state.toml")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone)]
    struct MockExecutor {
        restart_calls: Arc<AtomicUsize>,
        restart_ok: Arc<AtomicBool>,
        active_after: Arc<AtomicBool>,
    }

    impl MockExecutor {
        fn new(restart_ok: bool, active_after: bool) -> Self {
            Self {
                restart_calls: Arc::new(AtomicUsize::new(0)),
                restart_ok: Arc::new(AtomicBool::new(restart_ok)),
                active_after: Arc::new(AtomicBool::new(active_after)),
            }
        }
    }

    impl ServiceExecutor for MockExecutor {
        fn restart_unit<'a>(
            &'a self,
            _unit: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, ExecOutcome> {
            self.restart_calls.fetch_add(1, Ordering::SeqCst);
            let ok = self.restart_ok.load(Ordering::SeqCst);
            Box::pin(async move {
                if ok {
                    ExecOutcome::Success
                } else {
                    ExecOutcome::Failed {
                        code: Some(1),
                        stderr: "unit failed".to_string(),
                    }
                }
            })
        }

        fn unit_state<'a>(
            &'a self,
            _unit: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, UnitState> {
            let active = self.active_after.load(Ordering::SeqCst);
            Box::pin(async move {
                if active {
                    UnitState::Active
                } else {
                    UnitState::Inactive
                }
            })
        }
    }

    fn test_healer_config(state_path: Option<PathBuf>) -> HealerConfig {
        HealerConfig {
            auto_heal: true,
            allowed_heal_units: vec!["nginx".to_string(), "postgresql.service".to_string()],
            max_restarts: 3,
            window_secs: 900,
            base_backoff_secs: 30,
            max_backoff_secs: 300,
            command_timeout_secs: 5,
            verify_delay_secs: 0,
            state_path,
        }
    }

    #[test]
    fn unit_name_validator_blocks_flags_and_shell_injection() {
        assert!(is_valid_unit_name("nginx"));
        assert!(is_valid_unit_name("postgresql@16.service"));
        assert!(is_valid_unit_name("my_app-1.service"));

        assert!(!is_valid_unit_name(""));
        assert!(!is_valid_unit_name("--force"));
        assert!(!is_valid_unit_name("-n"));
        assert!(!is_valid_unit_name("nginx; rm -rf /"));
        assert!(!is_valid_unit_name("nginx && id"));
        assert!(!is_valid_unit_name("../etc/passwd"));
        assert!(!is_valid_unit_name("unit\nname"));
    }

    #[tokio::test]
    async fn denies_unallowlisted_and_invalid_units_without_executing() {
        let mock = MockExecutor::new(true, true);
        let mut healer = Healer::with_executor(test_healer_config(None), mock.clone());

        assert_eq!(
            healer.heal_at("--force", 1000).await,
            HealOutcome::DeniedInvalidUnitName
        );
        assert_eq!(
            healer.heal_at("sshd", 1000).await,
            HealOutcome::DeniedNotAllowlisted
        );
        assert_eq!(mock.restart_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn enforces_exponential_backoff_circuit_breaker_and_persists_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("healer-state.toml");
        let mock = MockExecutor::new(true, true);
        let mut healer =
            Healer::with_executor(test_healer_config(Some(state_path.clone())), mock.clone());

        // Attempt 1 at t=1000 -> backoff 30s (next allowed 1030).
        assert_eq!(
            healer.heal_at("nginx", 1000).await,
            HealOutcome::RestartedVerified { attempt: 1 }
        );
        assert_eq!(
            healer.heal_at("nginx", 1010).await,
            HealOutcome::CoolingDown {
                retry_after_secs: 20
            }
        );

        // Attempt 2 at t=1030 -> backoff 60s (next allowed 1090).
        assert_eq!(
            healer.heal_at("nginx", 1030).await,
            HealOutcome::RestartedVerified { attempt: 2 }
        );
        assert_eq!(
            healer.heal_at("nginx", 1060).await,
            HealOutcome::CoolingDown {
                retry_after_secs: 30
            }
        );

        // Attempt 3 at t=1090 -> hits max_restarts=3 within 900s window.
        assert_eq!(
            healer.heal_at("nginx", 1090).await,
            HealOutcome::RestartedVerified { attempt: 3 }
        );

        // Simulate daemon restart: load brand-new Healer from persisted state file!
        let mut restarted_healer =
            Healer::with_executor(test_healer_config(Some(state_path)), mock.clone());
        assert!(matches!(
            restarted_healer.heal_at("nginx", 1300).await,
            HealOutcome::CircuitBreakerOpen {
                attempts_in_window: 3,
                max_restarts: 3,
                ..
            }
        ));
        assert_eq!(mock.restart_calls.load(Ordering::SeqCst), 3);

        // Once the 900s window clears (t = 2000), circuit closes and healing works again.
        assert_eq!(
            restarted_healer.heal_at("nginx", 2000).await,
            HealOutcome::RestartedVerified { attempt: 1 }
        );
        assert_eq!(mock.restart_calls.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn fails_closed_on_corrupt_state_and_rolls_back_failed_writes() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Corrupt existing state file must fail closed rather than resetting circuit breaker.
        let corrupt_path = dir.path().join("corrupt.toml");
        fs::write(&corrupt_path, "not valid [[[ toml").expect("write corrupt");
        let mock = MockExecutor::new(true, true);
        let mut corrupt_healer =
            Healer::with_executor(test_healer_config(Some(corrupt_path)), mock.clone());
        assert!(matches!(
            corrupt_healer.heal_at("nginx", 1000).await,
            HealOutcome::StatePersistFailed { .. }
        ));
        assert_eq!(mock.restart_calls.load(Ordering::SeqCst), 0);

        // 2. Construct healer while state path is absent (load succeeds cleanly), then obstruct
        //    the path with a directory before calling heal_at to exercise post-write rollback.
        let unwritable_dir_path = dir.path().join("occupied-dir");
        let mut rollback_healer = Healer::with_executor(
            test_healer_config(Some(unwritable_dir_path.clone())),
            mock.clone(),
        );
        assert!(rollback_healer.state_load_error.is_none());

        fs::create_dir(&unwritable_dir_path).expect("create blocking dir after init");
        assert!(matches!(
            rollback_healer.heal_at("nginx", 1000).await,
            HealOutcome::StatePersistFailed { .. }
        ));
        assert!(
            !rollback_healer.state.units.contains_key("nginx"),
            "failed state write must roll back in-memory attempt history"
        );
        assert_eq!(mock.restart_calls.load(Ordering::SeqCst), 0);

        // Removing the obstruction allows a subsequent heal attempt to succeed cleanly.
        fs::remove_dir(&unwritable_dir_path).expect("remove blocking dir");
        assert_eq!(
            rollback_healer.heal_at("nginx", 1000).await,
            HealOutcome::RestartedVerified { attempt: 1 }
        );
        assert_eq!(mock.restart_calls.load(Ordering::SeqCst), 1);
    }
}
