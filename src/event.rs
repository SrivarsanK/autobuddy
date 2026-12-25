use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub enum Event {
    SysHealth {
        cpu_pct: f32,
        ram_pct: f32,
        disk_pct: f32,
        disk_mount: Option<String>,
    },
    ServiceDown {
        name: String,
        kind: ServiceKind,
        reason: String,
    },
    ServiceRecovered {
        name: String,
        kind: ServiceKind,
    },
    HttpProbeFailed {
        name: String,
        url: String,
        reason: String,
    },
    HttpProbeRecovered {
        name: String,
        url: String,
        status: u16,
    },
    DangerousCommand {
        raw: String,
        cwd: PathBuf,
        blocked: bool,
    },
    CommandFinished {
        command: String,
        exit_code: i32,
        duration_secs: u64,
        log_tail: String,
    },
    AuthEvent {
        outcome: AuthOutcome,
        method: String,
        user: String,
        ip: String,
    },
    ModeChange {
        name: String,
    },
    HealRequest {
        name: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    Process,
    SystemdUnit,
}

impl std::fmt::Display for ServiceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Process => f.write_str("process"),
            Self::SystemdUnit => f.write_str("systemd unit"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOutcome {
    Accepted,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}
