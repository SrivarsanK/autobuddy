use crate::alert::AlertEngine;
use crate::auth::AuthGuard;
use crate::config::{
    BuddyMode, Config, load_mode_override, resolve_mode_state_path, save_mode_override,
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
use tokio::sync::{Mutex, mpsc};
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
        /// Send Telegram notification when the command completes (requires Telegram credentials).
        #[arg(long)]
        notify: bool,
        /// Also notify on exit code 0 when --notify is enabled (default: failures only).
        #[arg(long)]
        notify_on_success: bool,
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
            timeout,
            cmd,
        } => handle_watch(&cli.config, notify, notify_on_success, timeout, &cmd).await,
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
        && let Some(persisted_mode) = load_mode_override(&mode_path)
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
    timeout_secs: Option<u64>,
    cmd: &[String],
) -> anyhow::Result<i32> {
    let Some((program, args)) = cmd.split_first() else {
        bail!("watch requires a command after `--`");
    };

    let config = if config_path.exists() {
        Config::load(config_path)?
    } else {
        Config::default_with_env()
    };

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
            let mut alert_engine = AlertEngine::new(config.thresholds.clone(), BuddyMode::Chatty);
            let event = if let Some(rule) = &result.blocked_by_rule {
                Event::DangerousCommand {
                    raw: format!("{} (rule: {rule})", result.command_display),
                    cwd: std::env::current_dir().unwrap_or_default(),
                    blocked: true,
                }
            } else {
                Event::CommandFinished {
                    command: result.command_display.clone(),
                    exit_code: result.exit_code,
                    duration_secs: result.duration_secs,
                    log_tail: result.log_tail.clone(),
                }
            };
            if let Some((msg, sev)) = alert_engine.process(&event)
                && let Err(err) = bot.send_alert(&msg, sev).await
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
    if let Some(persisted_mode) = load_mode_override(&mode_state_path) {
        current_config.buddy_mode = persisted_mode;
    }

    let (tx, mut rx) = mpsc::channel::<Event>(128);
    let mut alert_engine =
        AlertEngine::new(current_config.thresholds.clone(), current_config.buddy_mode);
    let bot = TelegramBot::new(&current_config.telegram.bot_token, primary_chat_id);
    let auth_guard = Arc::new(Mutex::new(AuthGuard::new(
        allowed_chat_ids,
        &current_config.telegram.master_pin,
    )));
    let healer = Arc::new(Mutex::new(Healer::new(healer_cfg)));
    let pending_auto_retries: Arc<Mutex<HashMap<String, tokio::task::AbortHandle>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let outage_generations: Arc<Mutex<HashMap<String, u64>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut failed_alerts: VecDeque<(String, Severity)> = VecDeque::with_capacity(32);
    let mut alert_retry_ticker = tokio::time::interval(Duration::from_secs(30));
    alert_retry_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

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
                                let _ = bot.send_alert(
                                    &format!("Unknown mode `{name}`. Valid modes: silent, normal, chatty."),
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
                                let _ = bot.send_alert(
                                    &format!("Mode persisted: {new_mode:?}"),
                                    Severity::Info,
                                ).await;
                            }
                            Err(err) => {
                                error!(error = %err, "Failed to persist mode override; keeping previous mode");
                                let _ = bot.send_alert(
                                    &format!("Failed to persist mode change (previous mode kept): {err}"),
                                    Severity::Warning,
                                ).await;
                            }
                        }
                    }
                    Event::ServiceRecovered { ref name, kind } => {
                        if kind == ServiceKind::SystemdUnit {
                            {
                                let mut gens = outage_generations.lock().await;
                                let entry = gens.entry(name.clone()).or_insert(0);
                                *entry = entry.saturating_add(1);
                            }
                            let mut pending = pending_auto_retries.lock().await;
                            if let Some(handle) = pending.remove(name) {
                                handle.abort();
                                info!(unit = %name, "Canceled deferred auto-heal timer after unit recovery");
                            }
                        }
                        if let Some((msg, sev)) = alert_engine.process(&event)
                            && let Err(err) = bot.send_alert(&msg, sev).await
                        {
                            error!(error = %err, "Failed to send Telegram alert; queued for retry");
                            enqueue_failed_alert(&mut failed_alerts, msg, sev);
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
                            let generation = {
                                let mut gens = outage_generations.lock().await;
                                let entry = gens.entry(name.clone()).or_insert(0);
                                *entry = entry.saturating_add(1);
                                *entry
                            };
                            spawn_heal_task(
                                Arc::clone(&healer),
                                Arc::clone(&pending_auto_retries),
                                Arc::clone(&outage_generations),
                                bot.clone(),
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
                            if let Err(err) = bot.send_alert(&guidance, sev).await {
                                error!(error = %err, "Failed to send Telegram alert; queued for retry");
                                enqueue_failed_alert(&mut failed_alerts, guidance, sev);
                            }
                        }
                    }
                    Event::HealRequest { name } => {
                        spawn_heal_task(
                            Arc::clone(&healer),
                            Arc::clone(&pending_auto_retries),
                            Arc::clone(&outage_generations),
                            bot.clone(),
                            name,
                            false,
                            None,
                        );
                    }
                    other => {
                        if let Some((msg, sev)) = alert_engine.process(&other)
                            && let Err(err) = bot.send_alert(&msg, sev).await
                        {
                            error!(error = %err, "Failed to send Telegram alert; queued for retry");
                            enqueue_failed_alert(&mut failed_alerts, msg, sev);
                        }
                    }
                }
            }
            _ = alert_retry_ticker.tick(), if !failed_alerts.is_empty() => {
                while let Some((msg, sev)) = failed_alerts.front().cloned() {
                    match bot.send_alert(&msg, sev).await {
                        Ok(()) => {
                            failed_alerts.pop_front();
                        }
                        Err(err) => {
                            warn!(error = %err, pending = failed_alerts.len(), "Retry Telegram delivery still failing");
                            break;
                        }
                    }
                }
            }
            _ = shutdown_signal() => {
                info!("Shutting down autobuddy gracefully");
                #[cfg(target_os = "linux")]
                let _ = sd_notify::notify(&[NotifyState::Stopping]);
                break;
            }
        }
    }

    Ok(0)
}

fn enqueue_failed_alert(queue: &mut VecDeque<(String, Severity)>, msg: String, sev: Severity) {
    const MAX_RETRY_QUEUE: usize = 32;
    if queue.len() >= MAX_RETRY_QUEUE {
        queue.pop_front();
    }
    queue.push_back((msg, sev));
}

fn spawn_heal_task(
    healer: Arc<Mutex<Healer>>,
    pending_auto_retries: Arc<Mutex<HashMap<String, tokio::task::AbortHandle>>>,
    outage_generations: Arc<Mutex<HashMap<String, u64>>>,
    bot: TelegramBot,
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
        if let Some(expected_gen) = expected_generation {
            let current_gen = outage_generations.lock().await.get(&unit).copied();
            if current_gen != Some(expected_gen) {
                info!(unit = %unit, "Skipping stale auto-heal task after newer state transition");
                return;
            }
        }
        let (admission, executor, check_timeout) = {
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
                HealOutcome::CoolingDown { retry_after_secs } => Some((*retry_after_secs).max(1)),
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
        if let Err(err) = bot.send_alert(&msg, sev).await {
            error!(error = %err, "Failed to report heal outcome to Telegram");
        }

        if let Some(delay_secs) = retry_delay_secs {
            if let Some(expected_gen) = expected_generation {
                let current_gen = outage_generations.lock().await.get(&unit).copied();
                if current_gen != Some(expected_gen) {
                    return;
                }
            }
            let mut pending = pending_auto_retries.lock().await;
            if !pending.contains_key(&unit) {
                let healer_retry = Arc::clone(&healer);
                let pending_retry = Arc::clone(&pending_auto_retries);
                let gens_retry = Arc::clone(&outage_generations);
                let bot_retry = bot.clone();
                let unit_retry = unit.clone();
                let handle = tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                    {
                        let mut map = pending_retry.lock().await;
                        map.remove(&unit_retry);
                    }
                    if let Some(expected_gen) = expected_generation {
                        let current_gen = gens_retry.lock().await.get(&unit_retry).copied();
                        if current_gen != Some(expected_gen) {
                            info!(unit = %unit_retry, "Deferred auto-heal skipped: outage generation changed");
                            return;
                        }
                    }
                    match executor.unit_state(&unit_retry, check_timeout).await {
                        UnitState::Inactive => {}
                        UnitState::Active => {
                            info!(unit = %unit_retry, "Deferred auto-heal skipped: unit already active");
                            return;
                        }
                        UnitState::Unknown(reason) => {
                            warn!(unit = %unit_retry, reason = %reason, "Deferred auto-heal skipped: unit state unknown");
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
                            pending_retry,
                            gens_retry,
                            bot_retry,
                            unit_retry,
                            true,
                            expected_generation,
                        );
                    }
                });
                pending.insert(unit.clone(), handle.abort_handle());
            }
        }
    });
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
