use crate::config::{BuddyMode, Thresholds};
use crate::event::{AuthOutcome, Event, Severity};
use std::collections::HashMap;
use std::time::{Duration, Instant};

struct CooldownEntry {
    emitted_at: Instant,
    severity: Severity,
}

pub struct AlertEngine {
    thresholds: Thresholds,
    mode: BuddyMode,
    cooldowns: HashMap<String, CooldownEntry>,
    cooldown_duration: Duration,
}

impl AlertEngine {
    pub fn new(thresholds: Thresholds, mode: BuddyMode) -> Self {
        let cooldown_duration = Duration::from_secs(thresholds.alert_cooldown_secs);
        Self {
            thresholds,
            mode,
            cooldowns: HashMap::new(),
            cooldown_duration,
        }
    }

    pub fn mode(&self) -> BuddyMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: BuddyMode) {
        self.mode = mode;
    }

    pub fn process(&mut self, event: &Event) -> Option<(String, Severity)> {
        self.process_at(event, Instant::now())
    }

    pub fn process_at(&mut self, event: &Event, now: Instant) -> Option<(String, Severity)> {
        let (key, message, severity, bypass_cooldown) = match event {
            Event::SysHealth {
                cpu_pct,
                ram_pct,
                disk_pct,
                disk_mount,
            } => {
                let mut msgs = Vec::new();
                let mut sev = Severity::Info;

                if *cpu_pct > self.thresholds.cpu_pct {
                    msgs.push(format!(
                        "CPU high: {cpu_pct:.1}% (limit: {:.1}%)",
                        self.thresholds.cpu_pct
                    ));
                    sev = sev.max(Severity::Warning);
                }
                if *ram_pct > self.thresholds.ram_pct {
                    msgs.push(format!(
                        "RAM high: {ram_pct:.1}% (limit: {:.1}%)",
                        self.thresholds.ram_pct
                    ));
                    sev = sev.max(Severity::Warning);
                }
                if *disk_pct > self.thresholds.disk_pct {
                    let mount_label = disk_mount
                        .as_deref()
                        .map(|m| format!(" on {m}"))
                        .unwrap_or_default();
                    msgs.push(format!(
                        "Disk high{mount_label}: {disk_pct:.1}% (limit: {:.1}%)",
                        self.thresholds.disk_pct
                    ));
                    // Disk > 95% escalates to Critical.
                    sev = if *disk_pct >= 95.0 {
                        Severity::Critical
                    } else {
                        sev.max(Severity::Warning)
                    };
                }

                if msgs.is_empty() {
                    return None;
                }
                ("syshealth".to_string(), msgs.join(", "), sev, false)
            }
            Event::ServiceDown { name, kind, reason } => (
                format!("service_down:{kind:?}:{name}"),
                format!("Service down ({kind}): {name} ({reason})"),
                Severity::Critical,
                false,
            ),
            Event::ServiceRecovered { name, kind } => {
                self.cooldowns
                    .remove(&format!("service_down:{kind:?}:{name}"));
                (
                    format!("service_up:{kind:?}:{name}"),
                    format!("Service recovered ({kind}): {name} is healthy again."),
                    Severity::Info,
                    true,
                )
            }
            Event::HttpProbeFailed { name, reason, .. } => (
                format!("http_down:{name}"),
                format!("HTTP probe failed [{name}]: {reason}"),
                Severity::Critical,
                false,
            ),
            Event::HttpProbeRecovered { name, status, .. } => {
                self.cooldowns.remove(&format!("http_down:{name}"));
                (
                    format!("http_up:{name}"),
                    format!("HTTP probe recovered [{name}]: HTTP {status}"),
                    Severity::Info,
                    true,
                )
            }
            Event::DangerousCommand { raw, cwd, blocked } => {
                let action = if *blocked { "blocked" } else { "detected" };
                let msg = if cwd.as_os_str().is_empty() {
                    format!("Dangerous command {action}: {raw}")
                } else {
                    format!("Dangerous command {action} in {}: {raw}", cwd.display())
                };
                (
                    format!("dangerous_cmd:{raw}"),
                    msg,
                    Severity::Critical,
                    false,
                )
            }
            Event::CommandFinished {
                command,
                exit_code,
                duration_secs,
                log_tail,
            } => {
                if *exit_code == 0 {
                    (
                        format!("watch_ok:{command}"),
                        format!("Command succeeded in {duration_secs}s: {command}"),
                        Severity::Info,
                        true,
                    )
                } else {
                    let mut msg =
                        format!("Command failed (exit {exit_code}, {duration_secs}s): {command}");
                    if !log_tail.trim().is_empty() {
                        msg.push_str(&format!("\n\nLast output:\n{log_tail}"));
                    }
                    if let Some(hint) = oracle_diagnose(log_tail) {
                        msg.push_str(&format!("\n\nHint: {hint}"));
                    }
                    (
                        format!("watch_fail:{command}"),
                        msg,
                        Severity::Critical,
                        true,
                    )
                }
            }
            Event::AuthEvent {
                outcome,
                method,
                user,
                ip,
            } => match outcome {
                AuthOutcome::Accepted => (
                    format!("auth_ok:{user}:{ip}"),
                    format!("SSH login accepted ({method}) for user {user} from {ip}"),
                    Severity::Info,
                    false,
                ),
                AuthOutcome::Failed => (
                    format!("auth_fail:{ip}"),
                    format!("SSH login failed ({method}) for user {user} from {ip}"),
                    Severity::Warning,
                    false,
                ),
            },
            Event::ModeChange { .. } | Event::HealRequest { .. } => return None,
        };

        let passes_mode = match self.mode {
            BuddyMode::Silent => severity >= Severity::Critical,
            BuddyMode::Normal => severity >= Severity::Warning,
            BuddyMode::Chatty => true,
        };
        if !passes_mode {
            return None;
        }

        if !bypass_cooldown
            && let Some(last) = self.cooldowns.get(&key)
            && now.saturating_duration_since(last.emitted_at) < self.cooldown_duration
            && severity <= last.severity
        {
            return None;
        }

        self.cooldowns.insert(
            key,
            CooldownEntry {
                emitted_at: now,
                severity,
            },
        );
        Some((message, severity))
    }
}

/// Returns actionable diagnostics for common Rust, Node.js, Python, and Linux operational errors.
pub fn oracle_diagnose(log: &str) -> Option<&'static str> {
    if log.contains("cannot find value") {
        Some("Undefined variable in Rust. Check spelling, imports, and local scope.")
    } else if log.contains("unresolved import") {
        Some(
            "Unresolved Rust module import. Verify module visibility (`pub`) and Cargo.toml dependencies.",
        )
    } else if log.contains("mismatched types") {
        Some("Rust type mismatch. Check expected return/argument types and conversions.")
    } else if log.contains("use of moved value") {
        Some("Rust ownership error: value was moved. Borrow with `&` or clone where appropriate.")
    } else if log.contains("Address already in use") || log.contains("EADDRINUSE") {
        Some("Port conflict detected. Check running listeners (`ss -tulpn` or `lsof -i`).")
    } else if log.contains("Permission denied") || log.contains("EACCES") {
        Some("Permission denied. Check file ownership, mode bits, or service user privileges.")
    } else if log.contains("ModuleNotFoundError") || log.contains("Cannot find module") {
        Some("Missing runtime dependency. Verify virtualenv / node_modules installation.")
    } else if log.contains("Out of memory") || log.contains("Killed") {
        Some("Process likely terminated by OOM killer. Inspect `dmesg -T | grep -i oom`.")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn mock_thresholds(cpu: f32, ram: f32, disk: f32) -> Thresholds {
        Thresholds {
            cpu_pct: cpu,
            ram_pct: ram,
            disk_pct: disk,
            alert_cooldown_secs: 300,
        }
    }

    #[test]
    fn silent_mode_suppresses_warnings_but_keeps_critical() {
        let mut engine = AlertEngine::new(mock_thresholds(80.0, 90.0, 80.0), BuddyMode::Silent);
        let warn_evt = Event::SysHealth {
            cpu_pct: 95.0,
            ram_pct: 50.0,
            disk_pct: 10.0,
            disk_mount: Some("/".to_string()),
        };
        assert!(engine.process(&warn_evt).is_none());

        let crit_evt = Event::DangerousCommand {
            raw: "rm -rf /".to_string(),
            cwd: PathBuf::from("/"),
            blocked: true,
        };
        let (msg, sev) = engine.process(&crit_evt).expect("critical alert expected");
        assert_eq!(sev, Severity::Critical);
        assert!(msg.contains("blocked"));
    }

    #[test]
    fn disk_threshold_triggers_warning_and_critical_alerts() {
        let mut engine = AlertEngine::new(mock_thresholds(85.0, 90.0, 80.0), BuddyMode::Normal);
        let t0 = Instant::now();

        let disk_warn = Event::SysHealth {
            cpu_pct: 12.0,
            ram_pct: 30.0,
            disk_pct: 84.5,
            disk_mount: Some("/var".to_string()),
        };
        let (msg, sev) = engine
            .process_at(&disk_warn, t0)
            .expect("disk warning expected");
        assert_eq!(sev, Severity::Warning);
        assert!(msg.contains("Disk high on /var: 84.5%"));

        // Cooldown suppresses duplicate alert at the same severity within window.
        assert!(
            engine
                .process_at(&disk_warn, t0 + Duration::from_secs(10))
                .is_none()
        );

        // Escalation to Critical (>= 95% disk) MUST fire immediately during active Warning cooldown.
        let disk_crit = Event::SysHealth {
            cpu_pct: 12.0,
            ram_pct: 30.0,
            disk_pct: 96.2,
            disk_mount: Some("/".to_string()),
        };
        let (_, sev_crit) = engine
            .process_at(&disk_crit, t0 + Duration::from_secs(30))
            .expect("critical disk escalation must bypass active warning cooldown");
        assert_eq!(sev_crit, Severity::Critical);

        // Duplicate Critical inside the new cooldown window is still suppressed.
        assert!(
            engine
                .process_at(&disk_crit, t0 + Duration::from_secs(45))
                .is_none()
        );
    }

    #[test]
    fn service_down_alerts_separate_process_and_systemd_for_same_name() {
        let mut engine = AlertEngine::new(mock_thresholds(85.0, 90.0, 80.0), BuddyMode::Normal);
        let t0 = Instant::now();

        let proc_down = Event::ServiceDown {
            name: "nginx".to_string(),
            kind: crate::event::ServiceKind::Process,
            reason: "process not found".to_string(),
        };
        let unit_down = Event::ServiceDown {
            name: "nginx".to_string(),
            kind: crate::event::ServiceKind::SystemdUnit,
            reason: "systemd unit inactive".to_string(),
        };

        assert!(engine.process_at(&proc_down, t0).is_some());
        // Same service name monitored as a systemd unit must NOT be suppressed by process cooldown.
        assert!(
            engine
                .process_at(&unit_down, t0 + Duration::from_secs(5))
                .is_some()
        );
        // Duplicate unit down is still suppressed.
        assert!(
            engine
                .process_at(&unit_down, t0 + Duration::from_secs(10))
                .is_none()
        );
    }

    #[test]
    fn service_down_alerts_have_independent_cooldowns_per_service() {
        let mut engine = AlertEngine::new(mock_thresholds(85.0, 90.0, 80.0), BuddyMode::Normal);
        let t0 = Instant::now();

        let nginx = Event::ServiceDown {
            name: "nginx".to_string(),
            kind: crate::event::ServiceKind::SystemdUnit,
            reason: "inactive".to_string(),
        };
        let postgres = Event::ServiceDown {
            name: "postgresql".to_string(),
            kind: crate::event::ServiceKind::SystemdUnit,
            reason: "failed".to_string(),
        };

        assert!(engine.process_at(&nginx, t0).is_some());
        assert!(
            engine
                .process_at(&nginx, t0 + Duration::from_secs(5))
                .is_none()
        );
        // Different unit is NOT suppressed by nginx cooldown.
        assert!(
            engine
                .process_at(&postgres, t0 + Duration::from_secs(5))
                .is_some()
        );
    }

    #[test]
    fn command_failure_attaches_oracle_diagnosis() {
        let mut engine = AlertEngine::new(mock_thresholds(85.0, 90.0, 80.0), BuddyMode::Normal);
        let event = Event::CommandFinished {
            command: "cargo build".to_string(),
            exit_code: 101,
            duration_secs: 4,
            log_tail: "error[E0432]: unresolved import `foo::bar`".to_string(),
        };
        let (msg, sev) = engine.process(&event).expect("failure alert expected");
        assert_eq!(sev, Severity::Critical);
        assert!(msg.contains("Hint:"));
        assert!(msg.contains("Unresolved Rust module import"));
    }

    #[test]
    fn http_probe_alerts_omit_url_credentials_and_query_strings() {
        let mut engine = AlertEngine::new(mock_thresholds(85.0, 90.0, 80.0), BuddyMode::Chatty);
        let secret_url = "https://ops:superpass@internal.example.local/health?api_key=SECRET123";

        let down = Event::HttpProbeFailed {
            name: "payments-api".to_string(),
            url: secret_url.to_string(),
            reason: "HTTP 503 (expected 200)".to_string(),
        };
        let (down_msg, sev) = engine.process(&down).expect("probe fail alert");
        assert_eq!(sev, Severity::Critical);
        assert!(down_msg.contains("payments-api"));
        assert!(!down_msg.contains("superpass"));
        assert!(!down_msg.contains("SECRET123"));
        assert!(!down_msg.contains("internal.example.local"));

        let up = Event::HttpProbeRecovered {
            name: "payments-api".to_string(),
            url: secret_url.to_string(),
            status: 200,
        };
        let (up_msg, up_sev) = engine.process(&up).expect("probe recovery alert");
        assert_eq!(up_sev, Severity::Info);
        assert!(up_msg.contains("payments-api"));
        assert!(!up_msg.contains("SECRET123"));
        assert!(!up_msg.contains("internal.example.local"));
    }
}
