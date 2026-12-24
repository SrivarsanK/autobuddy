use autobuddy::alert::AlertEngine;
use autobuddy::auth::{AuthGuard, PinVerdict};
use autobuddy::config::{BuddyMode, Config, HealerConfig, HttpProbeConfig, Rules};
use autobuddy::event::{Event, Severity};
use autobuddy::healer::{BoxFuture, ExecOutcome, HealOutcome, Healer, ServiceExecutor, UnitState};
use autobuddy::telemetry::TelemetryCollector;
use autobuddy::watch_cmd::run_watched_command;
use autobuddy::watchers::auth_log::{LogTailer, parse_auth_line};
use autobuddy::watchers::service::{ProbeStatus, check_http_probe};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone)]
struct CountingExecutor {
    restarts: Arc<AtomicUsize>,
    succeed: bool,
    stable: bool,
}

impl ServiceExecutor for CountingExecutor {
    fn restart_unit<'a>(
        &'a self,
        _unit: &'a str,
        _timeout: Duration,
    ) -> BoxFuture<'a, ExecOutcome> {
        self.restarts.fetch_add(1, Ordering::SeqCst);
        let succeed = self.succeed;
        Box::pin(async move {
            if succeed {
                ExecOutcome::Success
            } else {
                ExecOutcome::Failed {
                    code: Some(1),
                    stderr: "failed to restart".to_string(),
                }
            }
        })
    }

    fn unit_state<'a>(&'a self, _unit: &'a str, _timeout: Duration) -> BoxFuture<'a, UnitState> {
        let stable = self.stable;
        Box::pin(async move {
            if stable {
                UnitState::Active
            } else {
                UnitState::Inactive
            }
        })
    }
}

#[test]
fn shipped_autobuddy_toml_loads_and_validates_without_crash() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let shipped = manifest_dir.join("autobuddy.toml");

    let cfg = Config::load_with_env(&shipped, |_| None).expect("shipped autobuddy.toml must load");
    assert!(!cfg.healer.auto_heal, "auto_heal must default to false");
    assert!(
        cfg.healer.allowed_heal_units.is_empty(),
        "allowed_heal_units must default to empty"
    );
    assert!(
        cfg.telegram.effective_chat_ids().is_empty(),
        "shipped config must not contain personal chat_id"
    );

    let local_report = cfg.validate(false);
    assert!(
        local_report.is_valid(),
        "shipped config must pass non-telegram validation: {:?}",
        local_report.errors
    );

    // Daemon startup validation MUST fail closed when secrets/chat_ids are absent.
    let daemon_report = cfg.validate(true);
    assert!(!daemon_report.is_valid());
}

#[test]
fn security_regression_secrets_never_persist_on_mode_save() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("autobuddy.toml");
    Config::default().save(&cfg_path).expect("write initial");

    let mut env = HashMap::new();
    env.insert("TELEGRAM_BOT_TOKEN", "999999:REAL_ENV_SECRET_TOKEN");
    env.insert("MASTER_PIN", "987654-secret-pin");
    env.insert("TELEGRAM_ALLOWED_CHAT_IDS", "55512345");

    let mut loaded = Config::load_with_env(&cfg_path, |k| env.get(k).map(|v| (*v).to_string()))
        .expect("load config");
    assert!(loaded.validate(true).is_valid());

    loaded.buddy_mode = BuddyMode::Chatty;
    loaded.save(&cfg_path).expect("persist mode change");

    let disk_text = std::fs::read_to_string(&cfg_path).expect("read config");
    assert!(!disk_text.contains("REAL_ENV_SECRET_TOKEN"));
    assert!(!disk_text.contains("987654-secret-pin"));
    assert!(!disk_text.contains("bot_token"));
    assert!(!disk_text.contains("master_pin"));
    assert!(
        !disk_text.contains("55512345"),
        "env-only chat_id grant must not be persisted into TOML"
    );
    assert!(disk_text.contains("buddy_mode = \"chatty\""));
}

#[test]
fn security_regression_telegram_chat_id_allowlist_and_pin_lockout() {
    let mut guard = AuthGuard::with_limits([777001], "StrongPin!2026", 3, Duration::from_secs(300));
    let t0 = Instant::now();

    assert!(!guard.is_chat_authorized(777002));
    assert_eq!(
        guard.verify_pin_at(777002, "StrongPin!2026", t0),
        PinVerdict::UnauthorizedChat
    );

    assert_eq!(
        guard.verify_pin_at(777001, "bad-1", t0),
        PinVerdict::Invalid {
            remaining_attempts: 2
        }
    );
    assert_eq!(
        guard.verify_pin_at(777001, "bad-2", t0 + Duration::from_secs(1)),
        PinVerdict::Invalid {
            remaining_attempts: 1
        }
    );
    assert_eq!(
        guard.verify_pin_at(777001, "bad-3", t0 + Duration::from_secs(2)),
        PinVerdict::LockedOut {
            retry_after_secs: 300
        }
    );
    assert!(matches!(
        guard.verify_pin_at(777001, "StrongPin!2026", t0 + Duration::from_secs(30)),
        PinVerdict::LockedOut { .. }
    ));
}

#[tokio::test]
async fn security_regression_healer_allowlist_and_persisted_circuit_breaker() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("state.toml");
    let restarts = Arc::new(AtomicUsize::new(0));
    let executor = CountingExecutor {
        restarts: Arc::clone(&restarts),
        succeed: true,
        stable: false,
    };

    let cfg = HealerConfig {
        auto_heal: true,
        allowed_heal_units: vec!["nginx.service".to_string()],
        max_restarts: 2,
        window_secs: 600,
        base_backoff_secs: 20,
        max_backoff_secs: 120,
        command_timeout_secs: 5,
        verify_delay_secs: 0,
        state_path: Some(state_path.clone()),
    };

    let mut healer = Healer::with_executor(cfg.clone(), executor.clone());
    assert_eq!(
        healer.heal_at("sshd.service", 100).await,
        HealOutcome::DeniedNotAllowlisted
    );
    assert_eq!(
        healer.heal_at("--force", 100).await,
        HealOutcome::DeniedInvalidUnitName
    );
    assert_eq!(
        healer.heal_at("nginx.service", 100).await,
        HealOutcome::RestartedUnstable { attempt: 1 }
    );
    assert_eq!(
        healer.heal_at("nginx.service", 105).await,
        HealOutcome::CoolingDown {
            retry_after_secs: 15
        }
    );
    assert_eq!(
        healer.heal_at("nginx.service", 125).await,
        HealOutcome::RestartedUnstable { attempt: 2 }
    );

    // Reload healer from persisted state file: circuit breaker MUST still trip.
    let mut reloaded = Healer::with_executor(cfg, executor);
    assert!(matches!(
        reloaded.heal_at("nginx.service", 200).await,
        HealOutcome::CircuitBreakerOpen {
            attempts_in_window: 2,
            max_restarts: 2,
            ..
        }
    ));
    assert_eq!(restarts.load(Ordering::SeqCst), 2);
}

#[test]
fn real_disk_telemetry_and_alert_engine_integration() {
    let mut collector = TelemetryCollector::new().expect("collector init");
    let snap = collector.sample(&[]);
    assert!(!snap.disks.is_empty());
    assert!(snap.max_disk_pct > 0.0);

    let mut cfg = Config::default();
    cfg.thresholds.disk_pct = 0.01;
    let mut engine = AlertEngine::new(cfg.thresholds, BuddyMode::Normal);
    let event = Event::SysHealth {
        cpu_pct: 5.0,
        ram_pct: 10.0,
        disk_pct: snap.max_disk_pct,
        disk_mount: snap.max_disk_mount.clone(),
    };
    let (msg, sev) = engine
        .process(&event)
        .expect("real disk sample above 0.01% must fire disk alert");
    assert!(msg.contains("Disk high"));
    assert!(sev >= Severity::Warning);
}

#[test]
fn auth_log_tailer_never_deletes_and_handles_short_lines() {
    let dir = tempfile::tempdir().expect("tempdir");
    let log_file = dir.path().join("auth.log");
    std::fs::write(
        &log_file,
        "1 2 3 4 5 6 7 8 Accepted password\nDec 24 01:02:03 srv sshd[9]: Accepted publickey for ops from 192.0.2.9 port 22 ssh2\n",
    )
    .expect("write log");

    let mut tailer = LogTailer::new(log_file.clone(), false);
    let lines = tailer.poll_new_lines().expect("poll lines");
    assert_eq!(lines.len(), 2);
    assert!(parse_auth_line(&lines[0]).is_none());
    assert!(parse_auth_line(&lines[1]).is_some());
    assert!(log_file.exists(), "log file must remain intact");
}

#[tokio::test]
async fn watch_command_handles_exit_codes_and_http_probe_works() {
    let rules = Rules::default();
    let blocked = run_watched_command("rm", &["-rf".to_string(), "/".to_string()], &rules, None)
        .await
        .expect("blocked result");
    assert_eq!(blocked.exit_code, 126);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 256];
        let _ = sock.read(&mut buf).await;
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write");
    });

    let probe = HttpProbeConfig {
        name: "api".to_string(),
        url: format!("http://{addr}/health"),
        expected_status: 200,
        timeout_secs: 3,
    };
    let client = reqwest::Client::new();
    assert_eq!(
        check_http_probe(&client, &probe).await,
        ProbeStatus::Healthy { status: 200 }
    );
    srv.await.expect("server join");
}

#[test]
fn security_regression_watch_cli_scrubs_autobuddy_secrets_from_child_env() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Write a `.env` file with Autobuddy credentials AND an unrelated project env var.
    std::fs::write(
        dir.path().join(".env"),
        "TELEGRAM_BOT_TOKEN=111111:DOTENV_SECRET_TOKEN\nMASTER_PIN=dotenv-master-pin\nUNRELATED_DOTENV_SECRET=should-not-leak\n",
    )
    .expect("write .env");

    let bin = env!("CARGO_BIN_EXE_autobuddy");
    let mut cmd = std::process::Command::new(bin);
    cmd.current_dir(dir.path())
        .env("TELEGRAM_BOT_TOKEN", "222222:PARENT_ENV_TOKEN")
        .env("MASTER_PIN", "parent-master-pin")
        .env("TELEGRAM_ALLOWED_CHAT_IDS", "999888777")
        .env("SAFE_CALLER_VAR", "caller-visible-ok")
        .arg("watch")
        .arg("--");

    #[cfg(windows)]
    cmd.args([
        "cmd",
        "/C",
        "echo TOKEN=%TELEGRAM_BOT_TOKEN% PIN=%MASTER_PIN% IDS=%TELEGRAM_ALLOWED_CHAT_IDS% DOT=%UNRELATED_DOTENV_SECRET% SAFE=%SAFE_CALLER_VAR%",
    ]);

    #[cfg(not(windows))]
    cmd.args([
        "sh",
        "-c",
        "printf 'TOKEN=%s PIN=%s IDS=%s DOT=%s SAFE=%s\\n' \"${TELEGRAM_BOT_TOKEN:-}\" \"${MASTER_PIN:-}\" \"${TELEGRAM_ALLOWED_CHAT_IDS:-}\" \"${UNRELATED_DOTENV_SECRET:-}\" \"${SAFE_CALLER_VAR:-}\"",
    ]);

    let output = cmd.output().expect("execute autobuddy watch");
    assert!(
        output.status.success(),
        "watch child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("SAFE=caller-visible-ok"),
        "caller non-secret env must remain intact: {stdout}"
    );
    assert!(
        !stdout.contains("DOTENV_SECRET_TOKEN")
            && !stdout.contains("PARENT_ENV_TOKEN")
            && !stdout.contains("dotenv-master-pin")
            && !stdout.contains("parent-master-pin")
            && !stdout.contains("999888777")
            && !stdout.contains("should-not-leak"),
        "wrapped child must NEVER see Autobuddy secrets or unexported .env entries: {stdout}"
    );
}
