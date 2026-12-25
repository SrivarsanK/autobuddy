use crate::alert::AlertEngine;
use crate::auth::AuthGuard;
use crate::config::{
    BuddyMode, Config, load_effective_mode_override, resolve_mode_state_path, save_mode_override,
    write_restricted_file,
};
use crate::event::{Event, ServiceKind, Severity};
use crate::healer::{
    HealAdmission, HealOutcome, Healer, ServiceExecutor, UnitState, default_state_path,
    execute_permit,
};
use crate::telegram::{Command as BotCommand, TelegramBot};
use crate::telemetry::collect_one_shot_snapshot;
use crate::watch_cmd::run_watched_command;
use crate::watchers::Watcher;
use crate::watchers::auth_log::AuthLogWatcher;
use crate::watchers::service::{
    ProbeStatus, ServiceWatcher, build_probe_client, check_http_probe, send_heartbeat,
};
use crate::watchers::syshealth::SysHealthWatcher;
use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use teloxide::repls::CommandReplExt;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tracing::{error, info, warn};

#[cfg(target_os = "linux")]
use sd_notify::NotifyState;

#[derive(Debug, Parser)]
#[command(
    name = "autobuddy",
    version,
    about = "Lean Rust server watchdog, command wrapper, and allowlisted self-healer with Telegram ChatOps"
)]
pub struct Cli {
    /// Path to autobuddy TOML configuration file.
    #[arg(
        short,
        long,
        global = true,
        default_value = "autobuddy.toml",
        env = "AUTOBUDDY_CONFIG"
    )]
    pub config: PathBuf,

    #[command(subcommand)]
    pub command: Option<SubCommand>,
}

#[derive(Debug, Subcommand)]
pub enum SubCommand {
    /// Run the monitoring daemon (default when no subcommand is given).
    Run {
        /// Execute a single non-networked check cycle and exit without starting the Telegram bot.
        #[arg(long)]
        dry_run: bool,
    },
    /// Generate a hardened default autobuddy.toml and restricted .env template.
    Init {
        /// Path for the generated environment secrets template.
        #[arg(long, default_value = ".env")]
        env_file: PathBuf,
        /// Overwrite existing config/env files if present.
        #[arg(long)]
        force: bool,
    },
    /// Validate configuration syntax, thresholds, allowlists, and secret isolation.
    Validate {
        /// Require TELEGRAM_BOT_TOKEN, MASTER_PIN, and allowed_chat_ids to be populated.
        #[arg(long)]
        require_telegram: bool,
        /// Optional EnvironmentFile-compatible secrets file loaded as pure data (no shell eval).
        #[arg(long)]
        env_file: Option<PathBuf>,
    },
    /// Run full local diagnostics (config, disk telemetry, systemd, optional Telegram API check).
    Doctor {
        /// Verify live Telegram bot token via getMe API call.
        #[arg(long)]
        check_telegram: bool,
    },
    /// Print live CPU, RAM, Disk, process, and HTTP probe snapshot (alias: check).
    #[command(alias = "check")]
    Status {
        /// Exit non-zero if any configured threshold, process, or HTTP probe is unhealthy.
        #[arg(long)]
        strict: bool,
    },
    /// Wrap a command, stream output, check dangerous rules, and optionally alert Telegram on completion.
    Watch {
        /// Send minimal Telegram summary on failure (program name, exit code, duration; no args, cwd, or output unless --notify-include-output is set).
        #[arg(long)]
        notify: bool,
        /// Also notify on exit code 0 when --notify is enabled (default: failures only).
        #[arg(long)]
        notify_on_success: bool,
        /// Include command arguments, working directory (on block), and command output tail in Telegram --notify alerts (may expose sensitive job data).
        #[arg(long)]
        notify_include_output: bool,
        /// Optional wall-clock timeout in seconds before terminating the child process.
        #[arg(long)]
        timeout: Option<u64>,
        /// Command and arguments to execute (pass after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
}

/// Executes the parsed CLI and returns the desired process exit code.
pub async fn dispatch(cli: Cli) -> anyhow::Result<i32> {
    let command = cli.command.unwrap_or(SubCommand::Run { dry_run: false });

    match command {
        SubCommand::Init { env_file, force } => handle_init(&cli.config, &env_file, force),
        SubCommand::Validate {
            require_telegram,
            env_file,
        } => handle_validate(&cli.config, require_telegram, env_file.as_deref()),
        SubCommand::Doctor { check_telegram } => handle_doctor(&cli.config, check_telegram).await,
        SubCommand::Status { strict } => handle_status(&cli.config, strict, true).await,
        SubCommand::Watch {
            notify,
            notify_on_success,
            notify_include_output,
            timeout,
            cmd,
        } => {
            handle_watch(
                &cli.config,
                notify,
                notify_on_success,
                notify_include_output,
                timeout,
                &cmd,
            )
            .await
        }
        SubCommand::Run { dry_run } => handle_run(&cli.config, dry_run).await,
    }
}

fn handle_init(config_path: &Path, env_path: &Path, force: bool) -> anyhow::Result<i32> {
    if config_path.exists() && !force {
        bail!(
            "config file {} already exists (pass --force to overwrite)",
            config_path.display()
        );
    }

    let default_cfg = Config::default();
    default_cfg
        .save(config_path)
        .with_context(|| format!("failed to create {}", config_path.display()))?;
    println!("Wrote config template: {}", config_path.display());

    if !env_path.exists() || force {
        let env_template = "\
# autobuddy secrets (keep mode 0600; never commit to git)
TELEGRAM_BOT_TOKEN=replace-with-your-bot-token
MASTER_PIN=replace-with-strong-pin
TELEGRAM_ALLOWED_CHAT_IDS=
RUST_LOG=autobuddy=info
";
        write_restricted_file(env_path, env_template)
            .with_context(|| format!("failed to create {}", env_path.display()))?;
        println!("Wrote restricted secrets template: {}", env_path.display());
    } else {
        println!(
            "Preserved existing env file: {} (pass --force to overwrite)",
            env_path.display()
        );
    }

    println!("Next steps:");
    println!(
        "  1. Fill TELEGRAM_BOT_TOKEN, MASTER_PIN, and TELEGRAM_ALLOWED_CHAT_IDS in {}",
        env_path.display()
    );
    println!(
        "  2. Run `autobuddy validate --config {}`",
        config_path.display()
    );
    Ok(0)
}

fn handle_validate(
    config_path: &Path,
    require_telegram: bool,
    env_file: Option<&Path>,
) -> anyhow::Result<i32> {
    let config = Config::load_with_env_file(config_path, env_file)?;
    let report = config.validate(require_telegram);

    for warning in &report.warnings {
        println!("WARN: {warning}");
    }
    for err in &report.errors {
        eprintln!("ERROR: {err}");
    }

    if report.is_valid() {
        println!(
            "OK: {} is valid (mode={:?}, auto_heal={}, allowlisted_units={}, telegram_ready={})",
            config_path.display(),
            config.buddy_mode,
            config.healer.auto_heal,
            config.healer.allowed_heal_units.len(),
            report.has_telegram_credentials
        );
        Ok(0)
    } else {
        eprintln!(
            "FAILED: {} validation error(s) in {}",
            report.errors.len(),
            config_path.display()
        );
        Ok(1)
    }
}

async fn handle_doctor(config_path: &Path, check_telegram: bool) -> anyhow::Result<i32> {
    println!("autobuddy doctor v{}", env!("CARGO_PKG_VERSION"));
    println!("Config path: {}", config_path.display());

    let config = Config::load(config_path)?;
    let report = config.validate(check_telegram);

    for w in &report.warnings {
        println!("  [WARN] {w}");
    }
    for e in &report.errors {
        eprintln!("  [FAIL] {e}");
    }

    let mounts = config.watchers.disk_mounts.clone();
    let snap = tokio::task::spawn_blocking(move || collect_one_shot_snapshot(&mounts))
        .await
        .context("telemetry task panicked")??;
    println!(
        "  [OK]   Telemetry: CPU {:.1}%, RAM {:.1}% ({}/{} MiB), Max Disk {:.1}% ({})",
        snap.cpu_pct,
        snap.ram_pct,
        snap.ram_used_bytes / 1024 / 1024,
        snap.ram_total_bytes / 1024 / 1024,
        snap.max_disk_pct,
        snap.max_disk_mount.as_deref().unwrap_or("n/a")
    );

    if config.watchers.auth_log {
        let auth_path = Path::new(&config.watchers.auth_log_path);
        if auth_path.exists() {
            println!("  [OK]   Auth log readable path: {}", auth_path.display());
        } else {
            println!(
                "  [WARN] Auth log enabled but file not found yet: {}",
                auth_path.display()
            );
        }
    }

    if check_telegram
        && report.has_telegram_credentials
        && let Some(chat_id) = config.telegram.primary_chat_id()
    {
        let bot = TelegramBot::new(&config.telegram.bot_token, chat_id);
        match bot.verify_credentials().await {
            Ok(username) => println!("  [OK]   Telegram bot authenticated as @{username}"),
            Err(err) => {
                eprintln!("  [FAIL] Telegram API check failed: {err}");
                return Ok(1);
            }
        }
    }

    Ok(if report.is_valid() { 0 } else { 1 })
}

async fn handle_status(
    config_path: &Path,
    strict: bool,
    run_network_probes: bool,
) -> anyhow::Result<i32> {
    let mut config = if config_path.exists() {
        Config::load(config_path)?
    } else {
        Config::default()
    };
    let effective_healer_state = config
        .healer
        .state_path
        .clone()
        .unwrap_or_else(|| default_state_path(config_path));
    if let Ok(mode_path) = resolve_mode_state_path(config_path, Some(&effective_healer_state))
        && let Some(persisted_mode) = load_effective_mode_override(&mode_path, config_path)
    {
        config.buddy_mode = persisted_mode;
    }

    let mounts = config.watchers.disk_mounts.clone();
    let procs = config.watchers.critical_processes.clone();
    let (snap, missing_procs) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let mut collector = crate::telemetry::TelemetryCollector::new()?;
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        let snap = collector.sample(&mounts);
        let missing = collector.find_missing_processes(&procs);
        Ok((snap, missing))
    })
    .await
    .context("telemetry task panicked")??;

    let mut unhealthy = false;
    println!("autobuddy status (mode: {:?})", config.buddy_mode);
    println!(
        "  CPU:    {:.1}% (threshold: {:.1}%)",
        snap.cpu_pct, config.thresholds.cpu_pct
    );
    println!(
        "  RAM:    {:.1}% ({}/{} MiB, threshold: {:.1}%)",
        snap.ram_pct,
        snap.ram_used_bytes / 1024 / 1024,
        snap.ram_total_bytes / 1024 / 1024,
        config.thresholds.ram_pct
    );
    println!(
        "  Disk:   {:.1}% on {} (threshold: {:.1}%)",
        snap.max_disk_pct,
        snap.max_disk_mount.as_deref().unwrap_or("n/a"),
        config.thresholds.disk_pct
    );
    println!("  Uptime: {}s", snap.uptime_secs);

    if snap.cpu_pct > config.thresholds.cpu_pct
        || snap.ram_pct > config.thresholds.ram_pct
        || snap.max_disk_pct > config.thresholds.disk_pct
    {
        unhealthy = true;
    }

    if !missing_procs.is_empty() {
        unhealthy = true;
        println!("  Missing processes: {}", missing_procs.join(", "));
    }

    if !config.http_probes.is_empty() {
        if run_network_probes {
            let client = build_probe_client()?;
            for probe in &config.http_probes {
                match check_http_probe(&client, probe).await {
                    ProbeStatus::Healthy { status } => {
                        println!("  HTTP [{}]: OK ({status})", probe.name);
                    }
                    ProbeStatus::Unhealthy { reason } => {
                        unhealthy = true;
                        println!("  HTTP [{}]: FAIL ({reason})", probe.name);
                    }
                }
            }
        } else {
            println!(
                "  HTTP probes: skipped ({} configured; non-networked dry-run)",
                config.http_probes.len()
            );
        }
    }

    if strict && unhealthy { Ok(2) } else { Ok(0) }
}

async fn handle_watch(
    config_path: &Path,
    notify: bool,
    notify_on_success: bool,
    notify_include_output: bool,
    timeout_secs: Option<u64>,
    cmd: &[String],
) -> anyhow::Result<i32> {
    let Some((program, args)) = cmd.split_first() else {
        bail!("watch requires a command after `--`");
    };

    let config = Config::load_for_watch(config_path, notify)?;

    let timeout = timeout_secs.map(Duration::from_secs);
    let result = run_watched_command(program, args, &config.rules, timeout).await?;

    if let Some(rule) = &result.blocked_by_rule {
        eprintln!("autobuddy: BLOCKED command matching dangerous rule `{rule}`");
    } else if result.timed_out {
        eprintln!(
            "autobuddy: command timed out after {}s: {}",
            result.duration_secs, result.command_display
        );
    }

    if let Some(hint) = result.hint {
        eprintln!("autobuddy hint: {hint}");
    }

    let should_notify = notify && (result.exit_code != 0 || notify_on_success);
    if should_notify {
        let report = config.validate_outbound_telegram();
        if report.is_valid()
            && report.has_telegram_credentials
            && let Some(chat_id) = config.telegram.primary_chat_id()
        {
            let bot = TelegramBot::new(&config.telegram.bot_token, chat_id);
            let cwd = if notify_include_output {
                std::env::current_dir().unwrap_or_default()
            } else {
                PathBuf::new()
            };
            if let Some((msg, sev)) = build_watch_notification(
                program,
                &result,
                &cwd,
                notify_include_output,
                &config.thresholds,
            ) && let Err(err) = bot.send_alert(&msg, sev).await
            {
                warn!(error = %err, "Failed to deliver Telegram notification for watch command");
            }
        } else {
            for err in &report.errors {
                warn!("--notify suppressed by config validation: {err}");
            }
        }
    }

    Ok(result.exit_code)
}

fn build_watch_notification(
    program: &str,
    result: &crate::watch_cmd::WatchResult,
    cwd: &Path,
    include_output: bool,
    thresholds: &crate::config::Thresholds,
) -> Option<(String, Severity)> {
    let program_name = Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(program);

    let mut alert_engine = AlertEngine::new(thresholds.clone(), BuddyMode::Chatty);
    let event = if let Some(rule) = &result.blocked_by_rule {
        if include_output {
            Event::DangerousCommand {
                raw: format!("{} (rule: {rule})", result.command_display),
                cwd: cwd.to_path_buf(),
                blocked: true,
            }
        } else {
            Event::DangerousCommand {
                raw: format!("{program_name} (blocked by configured rule; details omitted)"),
                cwd: PathBuf::new(),
                blocked: true,
            }
        }
    } else if include_output {
        Event::CommandFinished {
            command: result.command_display.clone(),
            exit_code: result.exit_code,
            duration_secs: result.duration_secs,
            log_tail: result.log_tail.clone(),
        }
    } else {
        Event::CommandFinished {
            command: program_name.to_string(),
            exit_code: result.exit_code,
            duration_secs: result.duration_secs,
            log_tail: String::new(),
        }
    };

    let (mut msg, sev) = alert_engine.process(&event)?;
    // Even in minimal privacy-preserving mode, append the static curated diagnostic hint
    // (which contains zero raw job output) if the failure matched a known signature.
    if !include_output
        && result.blocked_by_rule.is_none()
        && result.exit_code != 0
        && let Some(hint) = result.hint
    {
        msg.push_str(&format!("\n\nHint: {hint}"));
    }
    Some((msg, sev))
}

async fn handle_run(config_path: &Path, dry_run: bool) -> anyhow::Result<i32> {
    let mut current_config = Config::load(config_path)?;
    let report = current_config.validate(!dry_run);
    for w in &report.warnings {
        warn!("{w}");
    }
    if !report.is_valid() {
        for err in &report.errors {
            error!("{err}");
        }
        bail!(
            "configuration validation failed with {} error(s); run `autobuddy validate --config {}`",
            report.errors.len(),
            config_path.display()
        );
    }

    if dry_run {
        info!(config = %config_path.display(), "Running single non-networked dry-run health pass");
        return handle_status(config_path, false, false).await;
    }

    let primary_chat_id = current_config
        .telegram
        .primary_chat_id()
        .context("missing primary Telegram chat_id after validation")?;
    let allowed_chat_ids = current_config.telegram.effective_chat_ids();

    let mut healer_cfg = current_config.healer.clone();
    if healer_cfg.state_path.is_none() {
        healer_cfg.state_path = Some(default_state_path(config_path));
    }
    let mode_state_path = resolve_mode_state_path(config_path, healer_cfg.state_path.as_deref())?;
    if let Some(persisted_mode) = load_effective_mode_override(&mode_state_path, config_path) {
        current_config.buddy_mode = persisted_mode;
    }

    let (tx, mut rx) = mpsc::channel::<Event>(128);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut alert_engine =
        AlertEngine::new(current_config.thresholds.clone(), current_config.buddy_mode);
    let bot = TelegramBot::new(&current_config.telegram.bot_token, primary_chat_id);
    let alerts = AlertDispatcher::spawn(bot.clone(), shutdown_rx);
    let auth_guard = Arc::new(Mutex::new(AuthGuard::new(
        allowed_chat_ids,
        &current_config.telegram.master_pin,
    )));
    let healer = Arc::new(Mutex::new(Healer::new(healer_cfg)));
    let heal_coordinator = Arc::new(Mutex::new(AutoHealCoordinator::default()));

    info!(
        version = env!("CARGO_PKG_VERSION"),
        mode = ?current_config.buddy_mode,
        auto_heal = current_config.healer.auto_heal,
        allowed_heal_units = current_config.healer.allowed_heal_units.len(),
        "autobuddy daemon starting"
    );

    // Linux systemd watchdog heartbeat task.
    #[cfg(target_os = "linux")]
    {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                ticker.tick().await;
                let _ = sd_notify::notify(&[NotifyState::Watchdog]);
            }
        });
    }

    // Spawn SysHealth watcher.
    if current_config.watchers.syshealth {
        let tx_clone = tx.clone();
        let interval = Duration::from_secs(current_config.watchers.syshealth_interval_secs);
        let disk_mounts = current_config.watchers.disk_mounts.clone();
        tokio::spawn(async move {
            let watcher = SysHealthWatcher {
                interval,
                disk_mounts,
            };
            if let Err(err) = watcher.run(tx_clone).await {
                error!(error = %err, "SysHealthWatcher stopped with error");
            }
        });
    }

    // Spawn Service + HTTP probe watcher.
    if current_config.watchers.service
        && (!current_config.watchers.critical_processes.is_empty()
            || !current_config.watchers.systemd_units.is_empty()
            || !current_config.http_probes.is_empty())
    {
        let tx_clone = tx.clone();
        let watcher = ServiceWatcher::new(
            Duration::from_secs(current_config.watchers.service_interval_secs),
            current_config.watchers.critical_processes.clone(),
            current_config.watchers.systemd_units.clone(),
            current_config.http_probes.clone(),
        );
        tokio::spawn(async move {
            if let Err(err) = watcher.run(tx_clone).await {
                error!(error = %err, "ServiceWatcher stopped with error");
            }
        });
    }

    // Spawn non-destructive SSH AuthLog watcher.
    if current_config.watchers.auth_log {
        let tx_clone = tx.clone();
        let path = PathBuf::from(&current_config.watchers.auth_log_path);
        tokio::spawn(async move {
            let watcher = AuthLogWatcher::new(path);
            if let Err(err) = watcher.run(tx_clone).await {
                error!(error = %err, "AuthLogWatcher stopped with error");
            }
        });
    }

    // Optional dead-man's-switch outbound heartbeat ping.
    if let Some(heartbeat_url) = current_config.watchers.heartbeat_url.clone() {
        let interval = Duration::from_secs(current_config.watchers.heartbeat_interval_secs);
        tokio::spawn(async move {
            let client = match reqwest::Client::builder()
                .user_agent(concat!("autobuddy/", env!("CARGO_PKG_VERSION")))
                .build()
            {
                Ok(c) => c,
                Err(err) => {
                    error!(error = %err, "Failed to build heartbeat HTTP client");
                    return;
                }
            };
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                if let Err(err) = send_heartbeat(&client, &heartbeat_url).await {
                    warn!(error = %err, "Dead-man's-switch heartbeat ping failed");
                }
            }
        });
    }

    // Spawn Telegram command REPL gated by AuthGuard.
    let bot_for_repl = bot.bot();
    let tx_for_bot = tx.clone();
    let auth_for_bot = Arc::clone(&auth_guard);
    let mounts_for_bot = Arc::new(current_config.watchers.disk_mounts.clone());
    tokio::spawn(async move {
        BotCommand::repl(bot_for_repl, move |bot, msg, cmd| {
            let tx = tx_for_bot.clone();
            let auth = Arc::clone(&auth_for_bot);
            let mounts = Arc::clone(&mounts_for_bot);
            async move { TelegramBot::handle_command(bot, msg, cmd, &tx, auth, mounts).await }
        })
        .await;
    });

    #[cfg(target_os = "linux")]
    let _ = sd_notify::notify(&[NotifyState::Ready]);

    // Main event loop with graceful shutdown.
    // Outbound Telegram sends are handled asynchronously by `AlertDispatcher` so slow
    // network delivery can never block watcher events, healing, mode updates, or shutdown.
    loop {
        tokio::select! {
            Some(event) = rx.recv() => {
                match event {
                    Event::ModeChange { name } => {
                        let new_mode = match name.to_lowercase().as_str() {
                            "silent" => BuddyMode::Silent,
                            "normal" => BuddyMode::Normal,
                            "chatty" => BuddyMode::Chatty,
                            _ => {
                                warn!(mode = %name, "Ignoring unknown mode name");
                                alerts.enqueue(
                                    format!("Unknown mode `{name}`. Valid modes: silent, normal, chatty."),
                                    Severity::Warning,
                                ).await;
                                continue;
                            }
                        };

                        info!(mode = ?new_mode, path = %mode_state_path.display(), "Persisting runtime buddy mode override");
                        match save_mode_override(&mode_state_path, new_mode) {
                            Ok(()) => {
                                alert_engine.set_mode(new_mode);
                                current_config.buddy_mode = new_mode;
                                alerts.enqueue(
                                    format!("Mode persisted: {new_mode:?}"),
                                    Severity::Info,
                                ).await;
                            }
                            Err(err) => {
                                error!(error = %err, "Failed to persist mode override; keeping previous mode");
                                alerts.enqueue(
                                    format!("Failed to persist mode change (previous mode kept): {err}"),
                                    Severity::Warning,
                                ).await;
                            }
                        }
                    }
                    Event::ServiceRecovered { ref name, kind } => {
                        if kind == ServiceKind::SystemdUnit
                            && heal_coordinator.lock().await.on_service_recovered(name)
                        {
                            info!(unit = %name, "Canceled deferred auto-heal timer after unit recovery");
                        }
                        let incident_key = format!("service:{kind:?}:{name}");
                        // Always clear any unsent Down alert for this incident BEFORE applying the
                        // BuddyMode filter so Normal/Silent mode never delivers a stale Down alert
                        // after the service has already recovered.
                        alerts.supersede_incident(&incident_key).await;
                        if let Some((msg, sev)) = alert_engine.process(&event) {
                            alerts
                                .enqueue_for_incident(msg, sev, Some(incident_key))
                                .await;
                        }
                    }
                    Event::ServiceDown { ref name, kind, .. } => {
                        let should_auto_heal = {
                            let guard = healer.lock().await;
                            kind == ServiceKind::SystemdUnit
                                && guard.auto_heal_enabled()
                                && guard.is_unit_allowed(name)
                        };

                        if should_auto_heal {
                            let generation = heal_coordinator.lock().await.on_service_down(name);
                            spawn_heal_task(
                                Arc::clone(&healer),
                                Arc::clone(&heal_coordinator),
                                alerts.clone(),
                                name.clone(),
                                true,
                                Some(generation),
                            );
                        } else if let Some((msg, sev)) = alert_engine.process(&event) {
                            let guidance = if kind == ServiceKind::SystemdUnit {
                                format!("{msg}\n\nUse `/heal <pin> {name}` if this unit is allowlisted.")
                            } else {
                                msg
                            };
                            alerts
                                .enqueue_for_incident(
                                    guidance,
                                    sev,
                                    Some(format!("service:{kind:?}:{name}")),
                                )
                                .await;
                        }
                    }
                    Event::HealRequest { name } => {
                        spawn_heal_task(
                            Arc::clone(&healer),
                            Arc::clone(&heal_coordinator),
                            alerts.clone(),
                            name,
                            false,
                            None,
                        );
                    }
                    other => {
                        let incident_key = match &other {
                            Event::HttpProbeFailed { name, .. } => Some(format!("http:{name}")),
                            Event::HttpProbeRecovered { name, .. } => {
                                let key = format!("http:{name}");
                                alerts.supersede_incident(&key).await;
                                Some(key)
                            }
                            _ => None,
                        };
                        if let Some((msg, sev)) = alert_engine.process(&other) {
                            alerts.enqueue_for_incident(msg, sev, incident_key).await;
                        }
                    }
                }
            }
            _ = shutdown_signal() => {
                info!("Shutting down autobuddy gracefully");
                let _ = shutdown_tx.send(true);
                #[cfg(target_os = "linux")]
                let _ = sd_notify::notify(&[NotifyState::Stopping]);
                break;
            }
        }
    }

    Ok(0)
}

const MAX_ALERT_QUEUE: usize = 64;
const ALERT_RETRY_BASE_SECS: u64 = 5;
const ALERT_RETRY_MAX_SECS: u64 = 30;
const UNKNOWN_STATE_RETRY_BASE: Duration = Duration::from_secs(10);
const UNKNOWN_STATE_RETRY_MAX: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct QueuedAlert {
    id: u64,
    msg: String,
    sev: Severity,
    attempts: u32,
    incident_key: Option<String>,
}

#[derive(Default)]
struct AlertQueueState {
    next_id: u64,
    items: VecDeque<QueuedAlert>,
}

impl AlertQueueState {
    fn enqueue(&mut self, msg: String, sev: Severity, incident_key: Option<String>) {
        // Supersede any unsent transition for the exact same incident so queue rotation can
        // never deliver an obsolete Down alert after a newer Recovery alert (or vice versa).
        if let Some(ref key) = incident_key {
            self.items
                .retain(|existing| existing.incident_key.as_deref() != Some(key.as_str()));
        }
        if self.items.len() >= MAX_ALERT_QUEUE {
            // Prefer evicting the oldest non-Critical alert; if all slots hold Critical alerts,
            // never evict a Critical incident for a lower-severity Warning/Info message.
            if let Some(pos) = self.items.iter().position(|a| a.sev < Severity::Critical) {
                self.items.remove(pos);
            } else if sev < Severity::Critical {
                return;
            } else {
                self.items.pop_front();
            }
        }
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        self.items.push_back(QueuedAlert {
            id,
            msg,
            sev,
            attempts: 0,
            incident_key,
        });
    }

    fn complete_delivered(&mut self, id: u64) {
        if self.items.front().is_some_and(|head| head.id == id) {
            self.items.pop_front();
        }
    }

    /// Handles a failed head alert delivery:
    /// - Confirmed permanent Telegram rejections are removed immediately so they cannot clog
    ///   the queue.
    /// - Transient failures (network outage, 429, 5xx) are rotated to the back of the queue
    ///   and retained until connectivity recovers (subject to `MAX_ALERT_QUEUE` capacity).
    ///
    /// Returns `true` if the alert was dropped due to permanent rejection.
    fn record_failure(&mut self, id: u64, permanent: bool) -> bool {
        if !self.items.front().is_some_and(|head| head.id == id) {
            return false;
        }
        if let Some(mut item) = self.items.pop_front() {
            if permanent {
                return true;
            }
            item.attempts = item.attempts.saturating_add(1);
            self.items.push_back(item);
        }
        false
    }
}

/// Non-blocking outbound Telegram alert dispatcher backed by a dedicated delivery worker.
/// Retains transiently failed alerts (including auto-heal outcomes) in a bounded rotating
/// queue, supersedes obsolete transitions for the same incident, removes confirmed permanent
/// rejections immediately, and honors graceful shutdown.
#[derive(Clone)]
struct AlertDispatcher {
    state: Arc<Mutex<AlertQueueState>>,
    notify: Arc<Notify>,
}

impl AlertDispatcher {
    fn spawn(bot: TelegramBot, mut shutdown_rx: watch::Receiver<bool>) -> Self {
        let state = Arc::new(Mutex::new(AlertQueueState::default()));
        let notify = Arc::new(Notify::new());
        let worker_state = Arc::clone(&state);
        let worker_notify = Arc::clone(&notify);

        tokio::spawn(async move {
            let mut retry_delay_secs = ALERT_RETRY_BASE_SECS;
            let mut consecutive_failures: usize = 0;
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let next = { worker_state.lock().await.items.front().cloned() };
                let Some(item) = next else {
                    consecutive_failures = 0;
                    retry_delay_secs = ALERT_RETRY_BASE_SECS;
                    tokio::select! {
                        () = worker_notify.notified() => continue,
                        _ = shutdown_rx.changed() => break,
                    }
                };

                let send_res = tokio::select! {
                    res = bot.send_alert(&item.msg, item.sev) => res,
                    _ = shutdown_rx.changed() => break,
                };

                match send_res {
                    Ok(()) => {
                        worker_state.lock().await.complete_delivered(item.id);
                        consecutive_failures = 0;
                        retry_delay_secs = ALERT_RETRY_BASE_SECS;
                    }
                    Err(err) => {
                        let permanent = TelegramBot::is_permanent_rejection(&err);
                        let (dropped, pending) = {
                            let mut guard = worker_state.lock().await;
                            let dropped = guard.record_failure(item.id, permanent);
                            (dropped, guard.items.len())
                        };
                        if dropped {
                            error!(
                                error = %err,
                                pending,
                                "Dropping alert after permanent Telegram API rejection"
                            );
                        } else {
                            warn!(
                                error = %err,
                                attempt = item.attempts.saturating_add(1),
                                pending,
                                "Transient Telegram delivery failure; retained in rotating retry queue"
                            );
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            // Back off only after a full pass across queued items has failed, so
                            // unrelated alerts behind a single failing message are tried promptly.
                            if pending > 0 && consecutive_failures >= pending {
                                tokio::select! {
                                    () = tokio::time::sleep(Duration::from_secs(retry_delay_secs)) => {}
                                    _ = shutdown_rx.changed() => break,
                                }
                                retry_delay_secs =
                                    (retry_delay_secs.saturating_mul(2)).min(ALERT_RETRY_MAX_SECS);
                                consecutive_failures = 0;
                            }
                        }
                    }
                }
            }
        });

        Self { state, notify }
    }

    #[cfg(test)]
    fn recording() -> Self {
        Self {
            state: Arc::new(Mutex::new(AlertQueueState::default())),
            notify: Arc::new(Notify::new()),
        }
    }

    async fn enqueue(&self, msg: String, sev: Severity) {
        self.enqueue_for_incident(msg, sev, None).await;
    }

    async fn enqueue_for_incident(&self, msg: String, sev: Severity, incident_key: Option<String>) {
        self.state.lock().await.enqueue(msg, sev, incident_key);
        self.notify.notify_one();
    }

    /// Removes any unsent queued alert for an incident independent of BuddyMode filtering.
    async fn supersede_incident(&self, incident_key: &str) {
        self.state
            .lock()
            .await
            .items
            .retain(|existing| existing.incident_key.as_deref() != Some(incident_key));
    }
}

struct PendingRetry {
    generation: u64,
    abort_handle: tokio::task::AbortHandle,
}

/// Synchronizes per-unit outage generations and deferred auto-heal timers under a single lock
/// so an obsolete cooldown task can never occupy, suppress, or clear a newer outage's retry slot.
#[derive(Default)]
struct AutoHealCoordinator {
    generations: HashMap<String, u64>,
    pending_retries: HashMap<String, PendingRetry>,
}

impl AutoHealCoordinator {
    fn on_service_down(&mut self, unit: &str) -> u64 {
        let entry = self.generations.entry(unit.to_string()).or_insert(0);
        *entry = entry.saturating_add(1);
        let generation = *entry;
        if let Some(prev) = self.pending_retries.remove(unit) {
            prev.abort_handle.abort();
        }
        generation
    }

    fn on_service_recovered(&mut self, unit: &str) -> bool {
        let entry = self.generations.entry(unit.to_string()).or_insert(0);
        *entry = entry.saturating_add(1);
        if let Some(prev) = self.pending_retries.remove(unit) {
            prev.abort_handle.abort();
            true
        } else {
            false
        }
    }

    fn is_generation_current(&self, unit: &str, expected_gen: u64) -> bool {
        self.generations.get(unit).copied() == Some(expected_gen)
    }

    fn try_register_retry<F>(&mut self, unit: &str, expected_gen: u64, spawn_timer: F) -> bool
    where
        F: FnOnce() -> tokio::task::AbortHandle,
    {
        if !self.is_generation_current(unit, expected_gen) {
            return false;
        }
        if let Some(existing) = self.pending_retries.get(unit) {
            if existing.generation == expected_gen {
                return false;
            }
            existing.abort_handle.abort();
        }
        let abort_handle = spawn_timer();
        self.pending_retries.insert(
            unit.to_string(),
            PendingRetry {
                generation: expected_gen,
                abort_handle,
            },
        );
        true
    }

    fn take_active_retry(&mut self, unit: &str, expected_gen: u64) -> bool {
        if self
            .pending_retries
            .get(unit)
            .is_some_and(|entry| entry.generation == expected_gen)
        {
            self.pending_retries.remove(unit);
        }
        self.is_generation_current(unit, expected_gen)
    }
}

fn spawn_heal_task<E: ServiceExecutor + 'static>(
    healer: Arc<Mutex<Healer<E>>>,
    coordinator: Arc<Mutex<AutoHealCoordinator>>,
    alerts: AlertDispatcher,
    unit: String,
    automatic: bool,
    expected_generation: Option<u64>,
) {
    tokio::spawn(async move {
        let label = if automatic {
            "Auto-heal"
        } else {
            "Manual heal"
        };
        // Hold `coordinator` across `healer.admit_heal` (strict lock order: `coordinator` ->
        // `healer`) so a concurrent `ServiceRecovered` invalidation cannot interleave between
        // generation validation and permit admission. Both locks are dropped before `execute_permit`
        // performs any async restart or verification I/O.
        let (admission, executor, check_timeout) = {
            let coord_guard = if expected_generation.is_some() {
                Some(coordinator.lock().await)
            } else {
                None
            };
            if let (Some(expected_gen), Some(coord)) = (expected_generation, coord_guard.as_ref())
                && !coord.is_generation_current(&unit, expected_gen)
            {
                info!(unit = %unit, "Skipping stale auto-heal task after newer state transition");
                return;
            }
            let mut guard = healer.lock().await;
            (
                guard.admit_heal(&unit),
                guard.executor(),
                guard.command_timeout(),
            )
        };
        let outcome = match admission {
            HealAdmission::Rejected(outcome) => outcome,
            HealAdmission::Granted(permit) => execute_permit(executor.as_ref(), permit).await,
        };

        let retry_delay_secs = if automatic {
            match &outcome {
                HealOutcome::CoolingDown { retry_after_secs }
                | HealOutcome::CircuitBreakerOpen {
                    retry_after_secs, ..
                } => Some((*retry_after_secs).max(1)),
                HealOutcome::RestartFailed { .. } | HealOutcome::RestartedUnstable { .. } => {
                    Some(healer.lock().await.remaining_backoff_secs(&unit))
                }
                _ => None,
            }
        } else {
            None
        };

        let (msg, sev) = match outcome {
            HealOutcome::DeniedInvalidUnitName => (
                format!("{label} rejected for `{unit}`: invalid systemd unit name."),
                Severity::Warning,
            ),
            HealOutcome::DeniedNotAllowlisted => (
                format!("{label} denied for `{unit}`: unit is not in healer.allowed_heal_units."),
                Severity::Warning,
            ),
            HealOutcome::CoolingDown { retry_after_secs } => (
                format!(
                    "{label} for `{unit}` deferred by backoff cooldown ({retry_after_secs}s remaining)."
                ),
                Severity::Warning,
            ),
            HealOutcome::CircuitBreakerOpen {
                attempts_in_window,
                max_restarts,
                retry_after_secs,
            } => (
                format!(
                    "Circuit breaker OPEN for `{unit}` ({attempts_in_window}/{max_restarts} restarts in window). Automatic/manual restarts paused for {retry_after_secs}s; investigate logs!"
                ),
                Severity::Critical,
            ),
            HealOutcome::RestartedVerified { attempt } => (
                format!(
                    "{label} succeeded for `{unit}` (attempt #{attempt}): unit is active and stable."
                ),
                Severity::Info,
            ),
            HealOutcome::RestartedUnstable { attempt } => (
                format!(
                    "{label} restarted `{unit}` (attempt #{attempt}), but unit did not remain active. Manual inspection required."
                ),
                Severity::Critical,
            ),
            HealOutcome::RestartFailed { attempt, detail } => (
                format!("{label} failed for `{unit}` (attempt #{attempt}): {detail}"),
                Severity::Critical,
            ),
            HealOutcome::StatePersistFailed { detail } => (
                format!(
                    "{label} aborted for `{unit}`: could not persist circuit-breaker state ({detail})."
                ),
                Severity::Critical,
            ),
        };

        info!(unit = %unit, outcome = %msg, "Heal operation finished");
        alerts.enqueue(msg, sev).await;

        if let (Some(delay_secs), Some(expected_gen)) = (retry_delay_secs, expected_generation) {
            schedule_deferred_auto_heal(
                healer,
                coordinator,
                executor,
                check_timeout,
                alerts,
                unit,
                expected_gen,
                Duration::from_secs(delay_secs),
                UNKNOWN_STATE_RETRY_BASE,
                UNKNOWN_STATE_RETRY_MAX,
            )
            .await;
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn schedule_deferred_auto_heal<E: ServiceExecutor + 'static>(
    healer: Arc<Mutex<Healer<E>>>,
    coordinator: Arc<Mutex<AutoHealCoordinator>>,
    executor: Arc<E>,
    check_timeout: Duration,
    alerts: AlertDispatcher,
    unit: String,
    expected_gen: u64,
    delay: Duration,
    unknown_retry_delay: Duration,
    unknown_retry_max: Duration,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
        let mut coord = coordinator.lock().await;
        let healer_retry = Arc::clone(&healer);
        let coord_retry = Arc::clone(&coordinator);
        let executor_retry = Arc::clone(&executor);
        let alerts_retry = alerts.clone();
        let unit_retry = unit.clone();
        coord.try_register_retry(&unit, expected_gen, move || {
            let handle = tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let still_current = {
                    let mut c = coord_retry.lock().await;
                    c.take_active_retry(&unit_retry, expected_gen)
                };
                if !still_current {
                    info!(unit = %unit_retry, "Deferred auto-heal skipped: outage generation changed");
                    return;
                }
                match executor_retry.unit_state(&unit_retry, check_timeout).await {
                    UnitState::Inactive => {}
                    UnitState::Active => {
                        info!(unit = %unit_retry, "Deferred auto-heal skipped: unit already active");
                        return;
                    }
                    UnitState::Unknown(reason) => {
                        let next_delay = unknown_retry_delay.min(unknown_retry_max);
                        let next_backoff = next_delay
                            .checked_mul(2)
                            .unwrap_or(unknown_retry_max)
                            .min(unknown_retry_max);
                        warn!(
                            unit = %unit_retry,
                            reason = %reason,
                            retry_in_ms = next_delay.as_millis(),
                            "Deferred auto-heal state check returned Unknown; scheduling bounded re-check"
                        );
                        schedule_deferred_auto_heal(
                            healer_retry,
                            coord_retry,
                            executor_retry,
                            check_timeout,
                            alerts_retry,
                            unit_retry,
                            expected_gen,
                            next_delay,
                            next_backoff,
                            unknown_retry_max,
                        )
                        .await;
                        return;
                    }
                }
                let still_allowed = {
                    let guard = healer_retry.lock().await;
                    guard.auto_heal_enabled() && guard.is_unit_allowed(&unit_retry)
                };
                if still_allowed {
                    spawn_heal_task(
                        healer_retry,
                        coord_retry,
                        alerts_retry,
                        unit_retry,
                        true,
                        Some(expected_gen),
                    );
                }
            });
            handle.abort_handle()
        });
    })
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::HealerConfig;
    use crate::healer::{BoxFuture, ExecOutcome};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct ScriptedExecutor {
        states: Arc<std::sync::Mutex<VecDeque<UnitState>>>,
        restarts: Arc<AtomicUsize>,
    }

    impl ServiceExecutor for ScriptedExecutor {
        fn restart_unit<'a>(
            &'a self,
            _unit: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, ExecOutcome> {
            self.restarts.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { ExecOutcome::Success })
        }

        fn unit_state<'a>(
            &'a self,
            _unit: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, UnitState> {
            let next = self
                .states
                .lock()
                .expect("states lock")
                .pop_front()
                .unwrap_or(UnitState::Active);
            Box::pin(async move { next })
        }
    }

    #[tokio::test]
    async fn auto_heal_coordinator_prevents_stale_timer_from_blocking_new_outage() {
        let mut coord = AutoHealCoordinator::default();

        // Outage 1 starts (gen 1), then recovers (gen 2), then Outage 2 starts (gen 3).
        let gen1 = coord.on_service_down("nginx.service");
        assert_eq!(gen1, 1);
        assert!(!coord.on_service_recovered("nginx.service"));
        let gen2 = coord.on_service_down("nginx.service");
        assert_eq!(gen2, 3);

        // Stale cooldown task from Outage 1 arrives late and tries to register a timer.
        let stale_registered = coord.try_register_retry("nginx.service", gen1, || {
            tokio::spawn(async {}).abort_handle()
        });
        assert!(
            !stale_registered,
            "stale generation must not occupy retry slot"
        );

        // Outage 2 registers its deferred retry cleanly.
        let fresh_registered = coord.try_register_retry("nginx.service", gen2, || {
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_secs(60)).await;
            })
            .abort_handle()
        });
        assert!(
            fresh_registered,
            "current outage must retain its retry slot"
        );

        // Stale take_active_retry must neither clear Outage 2's timer nor report current.
        assert!(!coord.take_active_retry("nginx.service", gen1));
        assert!(
            coord.pending_retries.contains_key("nginx.service"),
            "stale wake must not remove newer outage's pending retry"
        );
        assert!(coord.on_service_recovered("nginx.service"));
    }

    #[tokio::test]
    async fn deferred_auto_heal_rechecks_after_unknown_and_enqueues_outcome_alert() {
        let dir = tempfile::tempdir().expect("tempdir");
        let restarts = Arc::new(AtomicUsize::new(0));
        // 1st deferred check: Unknown (timeout) -> must re-check, 0 restarts
        // 2nd deferred check: Inactive -> triggers heal restart
        // 3rd check (verify inside execute_permit): Active -> RestartedVerified
        let states = Arc::new(std::sync::Mutex::new(VecDeque::from([
            UnitState::Unknown("systemctl timed out".to_string()),
            UnitState::Inactive,
            UnitState::Active,
        ])));
        let executor = Arc::new(ScriptedExecutor {
            states,
            restarts: Arc::clone(&restarts),
        });
        let healer_cfg = HealerConfig {
            auto_heal: true,
            allowed_heal_units: vec!["nginx.service".to_string()],
            max_restarts: 3,
            window_secs: 600,
            base_backoff_secs: 1,
            max_backoff_secs: 10,
            command_timeout_secs: 5,
            verify_delay_secs: 0,
            state_path: Some(dir.path().join("healer-state.toml")),
        };
        let healer = Arc::new(Mutex::new(Healer::with_executor(
            healer_cfg,
            (*executor).clone(),
        )));
        let coordinator = Arc::new(Mutex::new(AutoHealCoordinator::default()));
        let alerts = AlertDispatcher::recording();

        let generation = coordinator.lock().await.on_service_down("nginx.service");
        schedule_deferred_auto_heal(
            Arc::clone(&healer),
            Arc::clone(&coordinator),
            executor,
            Duration::from_secs(2),
            alerts.clone(),
            "nginx.service".to_string(),
            generation,
            Duration::from_millis(15),
            Duration::from_millis(15),
            Duration::from_millis(30),
        )
        .await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while restarts.load(Ordering::SeqCst) == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(
            restarts.load(Ordering::SeqCst),
            1,
            "deferred auto-heal must retry after transient Unknown and restart once confirmed Inactive"
        );

        let alert_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut saw_heal_alert = false;
        while tokio::time::Instant::now() < alert_deadline {
            let guard = alerts.state.lock().await;
            if guard
                .items
                .iter()
                .any(|item| item.msg.contains("Auto-heal succeeded for `nginx.service`"))
            {
                saw_heal_alert = true;
                break;
            }
            drop(guard);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            saw_heal_alert,
            "auto-heal outcome must be enqueued into the retryable alert queue"
        );
    }

    #[tokio::test]
    async fn deferred_auto_heal_stops_unknown_rechecks_when_generation_advances() {
        let dir = tempfile::tempdir().expect("tempdir");
        let restarts = Arc::new(AtomicUsize::new(0));
        let states = Arc::new(std::sync::Mutex::new(VecDeque::from([
            UnitState::Unknown("transient timeout".to_string()),
            UnitState::Inactive,
        ])));
        let executor = Arc::new(ScriptedExecutor {
            states,
            restarts: Arc::clone(&restarts),
        });
        let healer_cfg = HealerConfig {
            auto_heal: true,
            allowed_heal_units: vec!["nginx.service".to_string()],
            max_restarts: 3,
            window_secs: 600,
            base_backoff_secs: 1,
            max_backoff_secs: 10,
            command_timeout_secs: 5,
            verify_delay_secs: 0,
            state_path: Some(dir.path().join("healer-state.toml")),
        };
        let healer = Arc::new(Mutex::new(Healer::with_executor(
            healer_cfg,
            (*executor).clone(),
        )));
        let coordinator = Arc::new(Mutex::new(AutoHealCoordinator::default()));
        let alerts = AlertDispatcher::recording();

        let generation = coordinator.lock().await.on_service_down("nginx.service");
        schedule_deferred_auto_heal(
            Arc::clone(&healer),
            Arc::clone(&coordinator),
            executor,
            Duration::from_secs(2),
            alerts,
            "nginx.service".to_string(),
            generation,
            Duration::from_millis(10),
            Duration::from_millis(80),
            Duration::from_millis(160),
        )
        .await;

        // Wait for first Unknown check to re-schedule, then advance generation via recovery.
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(
            coordinator
                .lock()
                .await
                .on_service_recovered("nginx.service")
        );
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert_eq!(
            restarts.load(Ordering::SeqCst),
            0,
            "recovery must cancel pending Unknown re-checks and prevent restarts"
        );
    }

    #[test]
    fn watch_notify_omits_args_cwd_and_output_unless_explicitly_opted_in() {
        let thresholds = crate::config::Thresholds::default();
        let failed = crate::watch_cmd::WatchResult {
            command_display: "/usr/bin/curl --header 'Authorization: Bearer SECRET_ARG'"
                .to_string(),
            exit_code: 22,
            duration_secs: 4,
            timed_out: false,
            blocked_by_rule: None,
            log_tail: "DB_PASSWORD=super-secret-output\nPermission denied".to_string(),
            hint: Some(
                "Permission denied. Check file ownership, mode bits, or service user privileges.",
            ),
        };

        let (minimal_msg, sev) = build_watch_notification(
            "/usr/bin/curl",
            &failed,
            Path::new("/srv/private-tenant"),
            false,
            &thresholds,
        )
        .expect("minimal notification");
        assert_eq!(sev, Severity::Critical);
        assert!(minimal_msg.contains("curl"));
        assert!(minimal_msg.contains("exit 22"));
        assert!(minimal_msg.contains("Permission denied."));
        assert!(!minimal_msg.contains("SECRET_ARG"));
        assert!(!minimal_msg.contains("super-secret-output"));
        assert!(!minimal_msg.contains("private-tenant"));

        let (verbose_msg, _) = build_watch_notification(
            "/usr/bin/curl",
            &failed,
            Path::new("/srv/private-tenant"),
            true,
            &thresholds,
        )
        .expect("opt-in verbose notification");
        assert!(verbose_msg.contains("SECRET_ARG"));
        assert!(verbose_msg.contains("super-secret-output"));

        let blocked = crate::watch_cmd::WatchResult {
            command_display: "rm -rf /srv/private-tenant/data".to_string(),
            exit_code: 126,
            duration_secs: 0,
            timed_out: false,
            blocked_by_rule: Some("rm -rf /srv/private-tenant".to_string()),
            log_tail: String::new(),
            hint: None,
        };
        let (blocked_minimal, _) = build_watch_notification(
            "rm",
            &blocked,
            Path::new("/srv/private-tenant"),
            false,
            &thresholds,
        )
        .expect("minimal blocked notification");
        assert!(blocked_minimal.contains("rm"));
        assert!(blocked_minimal.contains("blocked by configured rule"));
        assert!(!blocked_minimal.contains("private-tenant"));
        assert!(!blocked_minimal.contains("/srv/private-tenant"));

        let (blocked_verbose, _) = build_watch_notification(
            "rm",
            &blocked,
            Path::new("/srv/private-tenant"),
            true,
            &thresholds,
        )
        .expect("verbose blocked notification");
        assert!(blocked_verbose.contains("rm -rf /srv/private-tenant"));
    }

    #[test]
    fn alert_queue_retains_transient_failures_drops_permanent_and_supersedes_stale_transitions() {
        let mut q = AlertQueueState::default();
        q.enqueue(
            "Service down: nginx".to_string(),
            Severity::Critical,
            Some("service:SystemdUnit:nginx".to_string()),
        );
        q.enqueue(
            "Unrelated disk warning".to_string(),
            Severity::Warning,
            None,
        );

        // Transient failures rotate to the back and are retained beyond 12 retries.
        let down_id = q.items.front().expect("down").id;
        assert!(!q.record_failure(down_id, false));
        let next = q.items.front().expect("unrelated").clone();
        assert_eq!(next.msg, "Unrelated disk warning");
        q.complete_delivered(next.id);

        for _ in 0..20 {
            assert!(
                !q.record_failure(down_id, false),
                "transient failure must retain alert for retry after connectivity returns"
            );
        }
        assert_eq!(q.items.len(), 1);

        // Recovery for the same incident supersedes the unsent Down alert so Down can never
        // be delivered after Recovery.
        q.enqueue(
            "Service recovered: nginx".to_string(),
            Severity::Info,
            Some("service:SystemdUnit:nginx".to_string()),
        );
        assert_eq!(q.items.len(), 1);
        assert_eq!(
            q.items.front().expect("rec").msg,
            "Service recovered: nginx"
        );

        // Confirmed permanent rejection drops the alert immediately.
        let rec_id = q.items.front().expect("rec").id;
        assert!(q.record_failure(rec_id, true));
        assert!(q.items.is_empty());
    }

    #[tokio::test]
    async fn supersede_incident_clears_stale_down_alert_even_when_mode_filters_recovery() {
        let alerts = AlertDispatcher::recording();
        alerts
            .enqueue_for_incident(
                "Service down: nginx".to_string(),
                Severity::Critical,
                Some("service:SystemdUnit:nginx".to_string()),
            )
            .await;
        alerts
            .enqueue_for_incident(
                "HTTP probe failed [api]: timeout".to_string(),
                Severity::Critical,
                Some("http:api".to_string()),
            )
            .await;

        // Normal mode filters Info recovery messages, so supersede_incident must clear the
        // queued Down alert independently of AlertEngine output.
        alerts.supersede_incident("service:SystemdUnit:nginx").await;
        let items = &alerts.state.lock().await.items;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].incident_key.as_deref(), Some("http:api"));
    }

    #[test]
    fn alert_queue_never_evicts_critical_incident_for_lower_severity_alert() {
        let mut q = AlertQueueState::default();
        for i in 0..MAX_ALERT_QUEUE {
            q.enqueue(
                format!("Critical outage #{i}"),
                Severity::Critical,
                Some(format!("service:SystemdUnit:svc-{i}")),
            );
        }
        assert_eq!(q.items.len(), MAX_ALERT_QUEUE);

        // Incoming Warning/Info must be dropped instead of evicting an undelivered Critical alert.
        q.enqueue("SSH auth warning".to_string(), Severity::Warning, None);
        q.enqueue("Info heartbeat".to_string(), Severity::Info, None);
        assert_eq!(q.items.len(), MAX_ALERT_QUEUE);
        assert!(q.items.iter().all(|item| item.sev == Severity::Critical));
        assert_eq!(q.items[0].msg, "Critical outage #0");

        // A newer Critical alert may still evict the oldest Critical alert.
        q.enqueue(
            "Critical outage newest".to_string(),
            Severity::Critical,
            Some("service:SystemdUnit:svc-newest".to_string()),
        );
        assert_eq!(q.items.len(), MAX_ALERT_QUEUE);
        assert_eq!(q.items[0].msg, "Critical outage #1");
        assert_eq!(q.items.back().expect("tail").msg, "Critical outage newest");
    }

    #[tokio::test]
    async fn auto_heal_retries_after_transient_restart_failure_until_recovered() {
        #[derive(Clone)]
        struct FlakyRestartExecutor {
            restart_results: Arc<std::sync::Mutex<VecDeque<crate::healer::ExecOutcome>>>,
            restarts: Arc<AtomicUsize>,
        }

        impl ServiceExecutor for FlakyRestartExecutor {
            fn restart_unit<'a>(
                &'a self,
                _unit: &'a str,
                _timeout: Duration,
            ) -> crate::healer::BoxFuture<'a, crate::healer::ExecOutcome> {
                self.restarts.fetch_add(1, Ordering::SeqCst);
                let res = self
                    .restart_results
                    .lock()
                    .expect("lock")
                    .pop_front()
                    .unwrap_or(crate::healer::ExecOutcome::Success);
                Box::pin(async move { res })
            }

            fn unit_state<'a>(
                &'a self,
                _unit: &'a str,
                _timeout: Duration,
            ) -> crate::healer::BoxFuture<'a, UnitState> {
                // Report Inactive before second attempt succeeds, Active once attempt #2 completes.
                let attempts = self.restarts.load(Ordering::SeqCst);
                let state = if attempts >= 2 {
                    UnitState::Active
                } else {
                    UnitState::Inactive
                };
                Box::pin(async move { state })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let restarts = Arc::new(AtomicUsize::new(0));
        let executor = FlakyRestartExecutor {
            restart_results: Arc::new(std::sync::Mutex::new(VecDeque::from([
                crate::healer::ExecOutcome::Failed {
                    code: Some(1),
                    stderr: "systemd temporarily busy".to_string(),
                },
                crate::healer::ExecOutcome::Success,
            ]))),
            restarts: Arc::clone(&restarts),
        };
        let healer_cfg = HealerConfig {
            auto_heal: true,
            allowed_heal_units: vec!["nginx.service".to_string()],
            max_restarts: 3,
            window_secs: 600,
            base_backoff_secs: 1,
            max_backoff_secs: 5,
            command_timeout_secs: 5,
            verify_delay_secs: 0,
            state_path: Some(dir.path().join("healer-state.toml")),
        };
        let healer = Arc::new(Mutex::new(Healer::with_executor(healer_cfg, executor)));
        let coordinator = Arc::new(Mutex::new(AutoHealCoordinator::default()));
        let alerts = AlertDispatcher::recording();

        let generation = coordinator.lock().await.on_service_down("nginx.service");
        spawn_heal_task(
            Arc::clone(&healer),
            Arc::clone(&coordinator),
            alerts.clone(),
            "nginx.service".to_string(),
            true,
            Some(generation),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while restarts.load(Ordering::SeqCst) < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            restarts.load(Ordering::SeqCst),
            2,
            "auto-heal must schedule a backoff retry after RestartFailed and succeed on attempt #2"
        );

        let alert_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut saw_verified = false;
        while tokio::time::Instant::now() < alert_deadline {
            let guard = alerts.state.lock().await;
            if guard.items.iter().any(|item| {
                item.msg
                    .contains("Auto-heal succeeded for `nginx.service` (attempt #2)")
            }) {
                saw_verified = true;
                break;
            }
            drop(guard);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            saw_verified,
            "expected attempt #2 success alert after transient RestartFailed"
        );
    }

    #[tokio::test]
    async fn auto_heal_resumes_after_circuit_breaker_pause_expires() {
        #[derive(Clone)]
        struct BreakerRecoveryExecutor {
            restarts: Arc<AtomicUsize>,
        }

        impl ServiceExecutor for BreakerRecoveryExecutor {
            fn restart_unit<'a>(
                &'a self,
                _unit: &'a str,
                _timeout: Duration,
            ) -> crate::healer::BoxFuture<'a, crate::healer::ExecOutcome> {
                let n = self.restarts.fetch_add(1, Ordering::SeqCst) + 1;
                let res = if n == 1 {
                    crate::healer::ExecOutcome::Failed {
                        code: Some(1),
                        stderr: "transient outage".to_string(),
                    }
                } else {
                    crate::healer::ExecOutcome::Success
                };
                Box::pin(async move { res })
            }

            fn unit_state<'a>(
                &'a self,
                _unit: &'a str,
                _timeout: Duration,
            ) -> crate::healer::BoxFuture<'a, UnitState> {
                let n = self.restarts.load(Ordering::SeqCst);
                let state = if n >= 2 {
                    UnitState::Active
                } else {
                    UnitState::Inactive
                };
                Box::pin(async move { state })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let restarts = Arc::new(AtomicUsize::new(0));
        let executor = BreakerRecoveryExecutor {
            restarts: Arc::clone(&restarts),
        };
        let healer_cfg = HealerConfig {
            auto_heal: true,
            allowed_heal_units: vec!["nginx.service".to_string()],
            max_restarts: 1,
            window_secs: 2,
            base_backoff_secs: 1,
            max_backoff_secs: 2,
            command_timeout_secs: 5,
            verify_delay_secs: 0,
            state_path: Some(dir.path().join("healer-state.toml")),
        };
        let healer = Arc::new(Mutex::new(Healer::with_executor(healer_cfg, executor)));
        let coordinator = Arc::new(Mutex::new(AutoHealCoordinator::default()));
        let alerts = AlertDispatcher::recording();

        let generation = coordinator.lock().await.on_service_down("nginx.service");
        spawn_heal_task(
            Arc::clone(&healer),
            Arc::clone(&coordinator),
            alerts.clone(),
            "nginx.service".to_string(),
            true,
            Some(generation),
        );

        // Attempt #1 fails, attempt after 1s trips CircuitBreakerOpen (pause ~1s), and after
        // breaker pause expires, attempt #2 runs automatically and succeeds.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        while restarts.load(Ordering::SeqCst) < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(
            restarts.load(Ordering::SeqCst),
            2,
            "auto-heal must resume after CircuitBreakerOpen pause expires"
        );

        let alert_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let mut saw_open = false;
        let mut saw_recovered = false;
        while tokio::time::Instant::now() < alert_deadline && !(saw_open && saw_recovered) {
            let guard = alerts.state.lock().await;
            saw_open = guard.items.iter().any(|item| {
                item.msg
                    .contains("Circuit breaker OPEN for `nginx.service`")
            });
            saw_recovered = guard
                .items
                .iter()
                .any(|item| item.msg.contains("Auto-heal succeeded for `nginx.service`"));
            drop(guard);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(saw_open, "circuit breaker should open after max_restarts=1");
        assert!(
            saw_recovered,
            "auto-heal must succeed once circuit breaker pause expires"
        );
    }

    #[tokio::test]
    async fn recovery_before_admission_prevents_obsolete_auto_heal_permit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let restarts = Arc::new(AtomicUsize::new(0));
        let executor = ScriptedExecutor {
            states: Arc::new(std::sync::Mutex::new(VecDeque::from([UnitState::Active]))),
            restarts: Arc::clone(&restarts),
        };
        let healer_cfg = HealerConfig {
            auto_heal: true,
            allowed_heal_units: vec!["nginx.service".to_string()],
            max_restarts: 3,
            window_secs: 600,
            base_backoff_secs: 1,
            max_backoff_secs: 5,
            command_timeout_secs: 5,
            verify_delay_secs: 0,
            state_path: Some(dir.path().join("healer-state.toml")),
        };
        let healer = Arc::new(Mutex::new(Healer::with_executor(healer_cfg, executor)));
        let coordinator = Arc::new(Mutex::new(AutoHealCoordinator::default()));
        let alerts = AlertDispatcher::recording();

        let generation = coordinator.lock().await.on_service_down("nginx.service");
        // Hold coordinator lock while spawning the obsolete task, invalidate via recovery, then
        // release the lock so the task must observe the updated generation atomically before admit.
        {
            let mut coord = coordinator.lock().await;
            spawn_heal_task(
                Arc::clone(&healer),
                Arc::clone(&coordinator),
                alerts.clone(),
                "nginx.service".to_string(),
                true,
                Some(generation),
            );
            tokio::task::yield_now().await;
            coord.on_service_recovered("nginx.service");
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            restarts.load(Ordering::SeqCst),
            0,
            "obsolete auto-heal task must not obtain a permit once recovery invalidated generation"
        );
        assert!(alerts.state.lock().await.items.is_empty());
    }
}
