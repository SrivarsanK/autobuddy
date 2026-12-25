use crate::healer::is_valid_unit_name;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("failed to serialize config: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("failed to write config file {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Config {
    #[serde(default)]
    pub buddy_mode: BuddyMode,
    #[serde(default)]
    pub telegram: TelegramConfig,
    #[serde(default)]
    pub thresholds: Thresholds,
    #[serde(default)]
    pub watchers: Watchers,
    #[serde(default)]
    pub healer: HealerConfig,
    #[serde(default)]
    pub rules: Rules,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_probes: Vec<HttpProbeConfig>,
    #[serde(skip)]
    plaintext_secrets_in_file: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            buddy_mode: BuddyMode::Normal,
            telegram: TelegramConfig::default(),
            thresholds: Thresholds::default(),
            watchers: Watchers::default(),
            healer: HealerConfig::default(),
            rules: Rules::default(),
            http_probes: Vec::new(),
            plaintext_secrets_in_file: Vec::new(),
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BuddyMode {
    Silent,
    #[default]
    Normal,
    Chatty,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
pub struct TelegramConfig {
    /// Loaded from TELEGRAM_BOT_TOKEN env var. Never serialized back to TOML.
    #[serde(default, skip_serializing)]
    pub bot_token: String,
    /// Explicit file-backed allowlist of numeric Telegram chat IDs permitted to interact with this bot.
    #[serde(default)]
    pub allowed_chat_ids: Vec<i64>,
    /// Environment-only allowlist loaded from TELEGRAM_ALLOWED_CHAT_IDS. Never serialized to TOML.
    #[serde(skip)]
    pub env_allowed_chat_ids: Vec<i64>,
    /// Legacy single chat_id field accepted for backwards compatibility; merged into effective_chat_ids().
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<i64>,
    /// Loaded from MASTER_PIN env var. Never serialized back to TOML.
    #[serde(default, skip_serializing)]
    pub master_pin: String,
}

impl TelegramConfig {
    /// Returns deduplicated, non-zero authorized chat IDs from file and environment grants.
    pub fn effective_chat_ids(&self) -> Vec<i64> {
        let mut set = BTreeSet::new();
        for &id in self
            .allowed_chat_ids
            .iter()
            .chain(self.env_allowed_chat_ids.iter())
        {
            if id != 0 {
                set.insert(id);
            }
        }
        if let Some(id) = self.chat_id
            && id != 0
        {
            set.insert(id);
        }
        set.into_iter().collect()
    }

    /// Primary destination chat ID for outbound proactive alerts.
    /// Preserves explicit legacy `chat_id` as the default incident recipient when configured,
    /// before falling back to file-backed and environment-backed allowlists.
    pub fn primary_chat_id(&self) -> Option<i64> {
        self.chat_id
            .filter(|&id| id != 0)
            .or_else(|| self.allowed_chat_ids.iter().copied().find(|&id| id != 0))
            .or_else(|| {
                self.env_allowed_chat_ids
                    .iter()
                    .copied()
                    .find(|&id| id != 0)
            })
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Thresholds {
    #[serde(default = "default_cpu_pct")]
    pub cpu_pct: f32,
    #[serde(default = "default_ram_pct")]
    pub ram_pct: f32,
    #[serde(default = "default_disk_pct")]
    pub disk_pct: f32,
    #[serde(default = "default_alert_cooldown_secs")]
    pub alert_cooldown_secs: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            cpu_pct: default_cpu_pct(),
            ram_pct: default_ram_pct(),
            disk_pct: default_disk_pct(),
            alert_cooldown_secs: default_alert_cooldown_secs(),
        }
    }
}

fn default_cpu_pct() -> f32 {
    85.0
}
fn default_ram_pct() -> f32 {
    90.0
}
fn default_disk_pct() -> f32 {
    80.0
}
fn default_alert_cooldown_secs() -> u64 {
    300
}
fn default_true() -> bool {
    true
}
fn default_syshealth_interval_secs() -> u64 {
    30
}
fn default_service_interval_secs() -> u64 {
    10
}
fn default_auth_log_path() -> String {
    "/var/log/auth.log".to_string()
}
fn default_heartbeat_interval_secs() -> u64 {
    60
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Watchers {
    #[serde(default = "default_true")]
    pub syshealth: bool,
    #[serde(default = "default_syshealth_interval_secs")]
    pub syshealth_interval_secs: u64,
    #[serde(default)]
    pub disk_mounts: Vec<String>,
    #[serde(default = "default_true")]
    pub service: bool,
    #[serde(default = "default_service_interval_secs")]
    pub service_interval_secs: u64,
    #[serde(default)]
    pub critical_processes: Vec<String>,
    #[serde(default)]
    pub systemd_units: Vec<String>,
    #[serde(default)]
    pub auth_log: bool,
    #[serde(default = "default_auth_log_path")]
    pub auth_log_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_url: Option<String>,
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    // Legacy v0.1 watcher flags accepted during deserialization so older configs never crash.
    #[serde(default, skip_serializing)]
    pub auto_heal: Option<bool>,
    #[serde(default, skip_serializing)]
    pub process: Option<bool>,
    #[serde(default, skip_serializing)]
    pub sentinel: Option<bool>,
    #[serde(default, skip_serializing)]
    pub terminal: Option<bool>,
    #[serde(default, skip_serializing)]
    pub build: Option<bool>,
}

impl Default for Watchers {
    fn default() -> Self {
        Self {
            syshealth: true,
            syshealth_interval_secs: default_syshealth_interval_secs(),
            disk_mounts: Vec::new(),
            service: true,
            service_interval_secs: default_service_interval_secs(),
            critical_processes: Vec::new(),
            systemd_units: Vec::new(),
            auth_log: false,
            auth_log_path: default_auth_log_path(),
            heartbeat_url: None,
            heartbeat_interval_secs: default_heartbeat_interval_secs(),
            auto_heal: None,
            process: None,
            sentinel: None,
            terminal: None,
            build: None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct HealerConfig {
    #[serde(default)]
    pub auto_heal: bool,
    #[serde(default)]
    pub allowed_heal_units: Vec<String>,
    #[serde(default = "default_max_restarts")]
    pub max_restarts: u32,
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_base_backoff_secs")]
    pub base_backoff_secs: u64,
    #[serde(default = "default_max_backoff_secs")]
    pub max_backoff_secs: u64,
    #[serde(default = "default_command_timeout_secs")]
    pub command_timeout_secs: u64,
    #[serde(default = "default_verify_delay_secs")]
    pub verify_delay_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_path: Option<PathBuf>,
}

impl Default for HealerConfig {
    fn default() -> Self {
        Self {
            auto_heal: false,
            allowed_heal_units: Vec::new(),
            max_restarts: default_max_restarts(),
            window_secs: default_window_secs(),
            base_backoff_secs: default_base_backoff_secs(),
            max_backoff_secs: default_max_backoff_secs(),
            command_timeout_secs: default_command_timeout_secs(),
            verify_delay_secs: default_verify_delay_secs(),
            state_path: None,
        }
    }
}

fn default_max_restarts() -> u32 {
    3
}
fn default_window_secs() -> u64 {
    900
}
fn default_base_backoff_secs() -> u64 {
    30
}
fn default_max_backoff_secs() -> u64 {
    300
}
fn default_command_timeout_secs() -> u64 {
    15
}
fn default_verify_delay_secs() -> u64 {
    5
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct HttpProbeConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "default_expected_status")]
    pub expected_status: u16,
    #[serde(default = "default_http_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_expected_status() -> u16 {
    200
}
fn default_http_timeout_secs() -> u64 {
    5
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Rules {
    #[serde(default = "default_dangerous_commands")]
    pub dangerous_commands: Vec<String>,
    #[serde(default = "default_true")]
    pub block_on_match: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            dangerous_commands: default_dangerous_commands(),
            block_on_match: true,
        }
    }
}

fn default_dangerous_commands() -> Vec<String> {
    vec![
        "rm -rf".to_string(),
        "dd if=".to_string(),
        "mkfs".to_string(),
        ":(){:|:&};:".to_string(),
    ]
}

#[derive(Debug, Clone, Default)]
pub struct ValidationReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub has_telegram_credentials: bool,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

impl Config {
    /// Builds a default configuration overlaid with environment variables (used when
    /// running commands like `autobuddy watch --notify` without a TOML file on disk).
    pub fn default_with_env() -> Self {
        Self::default_with_env_fn(|key| std::env::var(key).ok())
    }

    pub fn default_with_env_fn<F>(env_fn: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut config = Self::default();
        apply_env_overlay(&mut config, env_fn);
        config
    }

    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        Self::load_with_env(path, |key| std::env::var(key).ok())
    }

    /// Loads config for `autobuddy watch` without mutating process environment variables.
    /// When `load_outbound_secrets` is false, credentials are not overlaid at all.
    /// When true (`--notify`), process env is checked first with an in-memory dotenv fallback
    /// using `dotenvy::dotenv_iter()` (supporting parent-directory `.env` discovery and
    /// dotenv syntax such as `export KEY=...` without modifying the process environment).
    pub fn load_for_watch<P: AsRef<Path>>(
        path: P,
        load_outbound_secrets: bool,
    ) -> Result<Self, ConfigError> {
        let path_ref = path.as_ref();
        if !load_outbound_secrets {
            return if path_ref.exists() {
                Self::load_with_env(path_ref, |_| None)
            } else {
                Ok(Self::default())
            };
        }

        let dotenv_vars: HashMap<String, String> = dotenvy::dotenv_iter()
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .collect();
        let lookup = |key: &str| {
            std::env::var(key)
                .ok()
                .or_else(|| dotenv_vars.get(key).cloned())
        };

        if path_ref.exists() {
            Self::load_with_env(path_ref, lookup)
        } else {
            Ok(Self::default_with_env_fn(lookup))
        }
    }

    /// Loads config and overlays variables from an optional EnvironmentFile-compatible file
    /// without invoking a shell or mutating process environment variables.
    /// When `env_file` is `Some`, ONLY that file's variables are consulted (no fallback to the
    /// caller's process environment), matching systemd's isolated `EnvironmentFile=` context.
    pub fn load_with_env_file<P: AsRef<Path>>(
        path: P,
        env_file: Option<&Path>,
    ) -> Result<Self, ConfigError> {
        let isolated = env_file.is_some();
        let file_vars = match env_file {
            Some(env_path) => parse_env_file(env_path)?,
            None => HashMap::new(),
        };
        Self::load_with_env(path, |key| {
            if isolated {
                file_vars.get(key).cloned()
            } else {
                std::env::var(key).ok()
            }
        })
    }

    pub fn load_with_env<P, F>(path: P, env_fn: F) -> Result<Self, ConfigError>
    where
        P: AsRef<Path>,
        F: Fn(&str) -> Option<String>,
    {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).map_err(|source| ConfigError::Read {
            path: path_ref.to_path_buf(),
            source,
        })?;

        let raw_table: toml::Table =
            toml::from_str(&content).map_err(|source| ConfigError::Parse {
                path: path_ref.to_path_buf(),
                source,
            })?;
        let has_healer_auto_heal = raw_table
            .get("healer")
            .and_then(|v| v.get("auto_heal"))
            .is_some();
        let has_watchers_service = raw_table
            .get("watchers")
            .and_then(|v| v.get("service"))
            .is_some();

        let mut config: Config = toml::from_str(&content).map_err(|source| ConfigError::Parse {
            path: path_ref.to_path_buf(),
            source,
        })?;

        if !config.telegram.bot_token.trim().is_empty() {
            config
                .plaintext_secrets_in_file
                .push("telegram.bot_token".to_string());
        }
        if !config.telegram.master_pin.trim().is_empty() {
            config
                .plaintext_secrets_in_file
                .push("telegram.master_pin".to_string());
        }

        // Overlay secrets and environment-only chat allowlist without mutating file-backed grants.
        apply_env_overlay(&mut config, env_fn);

        // Honor legacy v0.1 watcher flags ONLY when their v1.0 replacements were omitted.
        if !has_healer_auto_heal && let Some(legacy_auto_heal) = config.watchers.auto_heal {
            config.healer.auto_heal = legacy_auto_heal;
        }
        if !has_watchers_service && let Some(legacy_process) = config.watchers.process {
            config.watchers.service = legacy_process;
        }

        Ok(config)
    }

    /// Updates ONLY `buddy_mode` on disk by reloading the latest file-backed configuration
    /// without env overlays, preserving operator edits to chat/unit allowlists.
    pub fn persist_buddy_mode<P: AsRef<Path>>(
        path: P,
        new_mode: BuddyMode,
    ) -> Result<(), ConfigError> {
        let path_ref = path.as_ref();
        let mut disk_cfg = Self::load_with_env(path_ref, |_| None)?;
        disk_cfg.buddy_mode = new_mode;
        disk_cfg.save(path_ref)
    }

    /// Saves configuration atomically. Secret fields (`bot_token`, `master_pin`) are marked
    /// `#[serde(skip_serializing)]` and are never written to disk.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<(), ConfigError> {
        let path_ref = path.as_ref();
        let dir = match path_ref.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };

        let mut temp =
            tempfile::NamedTempFile::new_in(dir).map_err(|source| ConfigError::Write {
                path: path_ref.to_path_buf(),
                source,
            })?;

        let toml_string = toml::to_string_pretty(self)?;
        temp.write_all(toml_string.as_bytes())
            .and_then(|()| temp.flush())
            .map_err(|source| ConfigError::Write {
                path: path_ref.to_path_buf(),
                source,
            })?;

        temp.persist(path_ref).map_err(|err| ConfigError::Write {
            path: path_ref.to_path_buf(),
            source: err.error,
        })?;

        Ok(())
    }

    pub fn validate(&self, require_telegram: bool) -> ValidationReport {
        self.validate_with_mode(require_telegram, require_telegram)
    }

    /// Validates configuration for outbound-only Telegram notifications (`autobuddy watch --notify`):
    /// rejects plaintext TOML secrets and invalid config, requires bot_token + chat ID,
    /// and does NOT require an inbound administration MASTER_PIN.
    pub fn validate_outbound_telegram(&self) -> ValidationReport {
        self.validate_with_mode(true, false)
    }

    fn validate_with_mode(
        &self,
        require_telegram_outbound: bool,
        require_master_pin: bool,
    ) -> ValidationReport {
        let mut report = ValidationReport::default();

        // 1. Refuse plaintext secrets in TOML file.
        for field in &self.plaintext_secrets_in_file {
            report.errors.push(format!(
                "Plaintext secret found in config file at `{field}`. Remove it from TOML and supply it via environment variable or chmod 600 .env file."
            ));
        }

        // 2. Threshold bounds.
        for (label, value) in [
            ("thresholds.cpu_pct", self.thresholds.cpu_pct),
            ("thresholds.ram_pct", self.thresholds.ram_pct),
            ("thresholds.disk_pct", self.thresholds.disk_pct),
        ] {
            if !value.is_finite() || value <= 0.0 || value > 100.0 {
                report.errors.push(format!(
                    "{label} must be finite and in (0, 100], got {value}"
                ));
            }
        }
        if self.thresholds.alert_cooldown_secs > 86_400 {
            report.warnings.push(format!(
                "thresholds.alert_cooldown_secs ({}) exceeds 24 hours",
                self.thresholds.alert_cooldown_secs
            ));
        }

        // 3. Watcher intervals and unit names.
        if self.watchers.syshealth_interval_secs == 0 {
            report
                .errors
                .push("watchers.syshealth_interval_secs must be > 0".to_string());
        }
        if self.watchers.service_interval_secs == 0 {
            report
                .errors
                .push("watchers.service_interval_secs must be > 0".to_string());
        }
        for unit in &self.watchers.systemd_units {
            if !is_valid_unit_name(unit) {
                report.errors.push(format!(
                    "watchers.systemd_units contains invalid unit name `{unit}`"
                ));
            }
        }
        if let Some(url) = &self.watchers.heartbeat_url {
            if let Err(reason) = validate_http_url(url) {
                report
                    .errors
                    .push(format!("watchers.heartbeat_url is invalid: {reason}"));
            }
            if self.watchers.heartbeat_interval_secs == 0 {
                report
                    .errors
                    .push("watchers.heartbeat_interval_secs must be > 0".to_string());
            }
        }

        // 4. Healer policy and allowlist.
        for unit in &self.healer.allowed_heal_units {
            if !is_valid_unit_name(unit) {
                report.errors.push(format!(
                    "healer.allowed_heal_units contains invalid unit name `{unit}`"
                ));
            }
        }
        if self.healer.max_restarts == 0 {
            report
                .errors
                .push("healer.max_restarts must be > 0".to_string());
        }
        if self.healer.window_secs == 0 {
            report
                .errors
                .push("healer.window_secs must be > 0".to_string());
        }
        if self.healer.base_backoff_secs == 0 {
            report
                .errors
                .push("healer.base_backoff_secs must be > 0".to_string());
        }
        if self.healer.max_backoff_secs < self.healer.base_backoff_secs {
            report
                .errors
                .push("healer.max_backoff_secs must be >= healer.base_backoff_secs".to_string());
        }
        if self.healer.command_timeout_secs == 0 {
            report
                .errors
                .push("healer.command_timeout_secs must be > 0".to_string());
        }
        if self.healer.auto_heal && self.healer.allowed_heal_units.is_empty() {
            report.warnings.push(
                "healer.auto_heal is enabled, but healer.allowed_heal_units is empty (no unit will be restarted until explicitly allowlisted)".to_string(),
            );
        }

        // 5. HTTP probes.
        let mut seen_probe_names = HashSet::new();
        for probe in &self.http_probes {
            let trimmed_name = probe.name.trim();
            if trimmed_name.is_empty() {
                report
                    .errors
                    .push("http_probes entry must have a non-empty name".to_string());
            } else if !seen_probe_names.insert(trimmed_name.to_string()) {
                report.errors.push(format!(
                    "http_probes contains duplicate probe name `{trimmed_name}`"
                ));
            }
            if let Err(reason) = validate_http_url(&probe.url) {
                report.errors.push(format!(
                    "http_probes[{}] url `{}` is invalid: {reason}",
                    probe.name, probe.url
                ));
            }
            if !(100..=599).contains(&probe.expected_status) {
                report.errors.push(format!(
                    "http_probes[{}] expected_status ({}) must be in 100..=599",
                    probe.name, probe.expected_status
                ));
            }
            if probe.timeout_secs == 0 {
                report.errors.push(format!(
                    "http_probes[{}] timeout_secs must be > 0",
                    probe.name
                ));
            }
        }

        // 6. Telegram allowlist & credentials.
        if self.telegram.allowed_chat_ids.contains(&0) {
            report
                .errors
                .push("telegram.allowed_chat_ids must not contain 0".to_string());
        }
        if self.telegram.chat_id == Some(0) {
            report.errors.push(
                "telegram.chat_id must not be 0 (remove it or set a valid Telegram chat ID)"
                    .to_string(),
            );
        }

        let has_token = !self.telegram.bot_token.trim().is_empty();
        let has_pin = !self.telegram.master_pin.trim().is_empty();
        let has_chats = !self.telegram.effective_chat_ids().is_empty();
        report.has_telegram_credentials =
            has_token && has_chats && (!require_master_pin || has_pin);

        if has_pin && self.telegram.master_pin.len() < 6 {
            report.warnings.push(
                "MASTER_PIN is shorter than 6 characters; use a stronger PIN in production"
                    .to_string(),
            );
        }

        if require_telegram_outbound {
            if !has_token {
                report
                    .errors
                    .push("TELEGRAM_BOT_TOKEN is required to run the Telegram daemon".to_string());
            }
            if require_master_pin && !has_pin {
                report.errors.push(
                    "MASTER_PIN is required to authorize /mode and /heal commands".to_string(),
                );
            }
            if !has_chats {
                report.errors.push(
                    "At least one authorized chat ID must be configured in telegram.allowed_chat_ids or TELEGRAM_ALLOWED_CHAT_IDS"
                        .to_string(),
                );
            }
        } else if !(has_token && has_pin && has_chats) {
            report.warnings.push(
                "Telegram credentials/allowlist not fully configured (ok for local CLI commands; required for `autobuddy run`)"
                    .to_string(),
            );
        }

        report
    }
}

pub fn validate_http_url(raw: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(raw).map_err(|e| e.to_string())?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "unsupported scheme `{other}` (expected http or https)"
            ));
        }
    }
    if parsed.host_str().is_none() {
        return Err("URL must include a host".to_string());
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModeOverrideState {
    buddy_mode: BuddyMode,
}

fn apply_env_overlay<F>(config: &mut Config, env_fn: F)
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(token) = env_fn("TELEGRAM_BOT_TOKEN").filter(|s| !s.trim().is_empty()) {
        config.telegram.bot_token = token.trim().to_string();
    }
    if let Some(pin) = env_fn("MASTER_PIN").filter(|s| !s.trim().is_empty()) {
        config.telegram.master_pin = pin.trim().to_string();
    }
    if let Some(raw_ids) = env_fn("TELEGRAM_ALLOWED_CHAT_IDS") {
        for part in raw_ids.split(',') {
            let trimmed = part.trim();
            if let Ok(id) = trimmed.parse::<i64>()
                && id != 0
                && !config.telegram.env_allowed_chat_ids.contains(&id)
            {
                config.telegram.env_allowed_chat_ids.push(id);
            }
        }
    }
}

fn normalized_path_key(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
        }
        _ => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    match path.file_name() {
        Some(name) => parent.join(name),
        None => parent,
    }
}

fn paths_alias(a: &Path, b: &Path) -> bool {
    let ka = normalized_path_key(a);
    let kb = normalized_path_key(b);
    #[cfg(windows)]
    {
        ka.to_string_lossy()
            .eq_ignore_ascii_case(&kb.to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        ka == kb
    }
}

/// Computes a daemon-owned runtime mode override file path guaranteed to be distinct from
/// both `config_path` and `healer_state_path`, so `/mode` never overwrites operator-owned
/// configuration or healer circuit-breaker state.
pub fn resolve_mode_state_path(
    config_path: &Path,
    healer_state_path: Option<&Path>,
) -> Result<PathBuf, ConfigError> {
    let base_dir = healer_state_path
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| config_path.parent().filter(|p| !p.as_os_str().is_empty()))
        .unwrap_or_else(|| Path::new("."));

    for candidate_name in [
        "autobuddy.mode.toml",
        "autobuddy.runtime-mode.toml",
        ".autobuddy-mode-override.toml",
    ] {
        let candidate = base_dir.join(candidate_name);
        let aliases_config = paths_alias(&candidate, config_path);
        let aliases_healer = healer_state_path.is_some_and(|hp| paths_alias(&candidate, hp));
        if !aliases_config && !aliases_healer {
            return Ok(candidate);
        }
    }

    Err(ConfigError::Write {
        path: base_dir.join("autobuddy.mode.toml"),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "mode state path aliases config or healer state path",
        ),
    })
}

/// Backwards-compatible convenience wrapper returning a guaranteed non-aliasing path.
pub fn default_mode_state_path(config_path: &Path, healer_state_path: Option<&Path>) -> PathBuf {
    resolve_mode_state_path(config_path, healer_state_path).unwrap_or_else(|_| {
        let parent = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        parent.join(".autobuddy-mode-override.toml")
    })
}

/// Loads a previously persisted runtime `buddy_mode` override, if present and valid.
pub fn load_mode_override(path: &Path) -> Option<BuddyMode> {
    let content = fs::read_to_string(path).ok()?;
    match toml::from_str::<ModeOverrideState>(&content) {
        Ok(state) => Some(state.buddy_mode),
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "Ignoring unreadable mode override state file"
            );
            None
        }
    }
}

/// Loads a previously persisted runtime `buddy_mode` override ONLY when `config_path` has
/// not been modified more recently than the override file, so an operator's explicit edit
/// to `autobuddy.toml` followed by a restart always takes precedence over an older ChatOps
/// `/mode` override.
pub fn load_effective_mode_override(mode_path: &Path, config_path: &Path) -> Option<BuddyMode> {
    let mode_mtime = fs::metadata(mode_path).and_then(|m| m.modified()).ok();
    let cfg_mtime = fs::metadata(config_path).and_then(|m| m.modified()).ok();
    if let (Some(cm), Some(mm)) = (cfg_mtime, mode_mtime)
        && cm > mm
    {
        tracing::info!(
            config = %config_path.display(),
            mode_state = %mode_path.display(),
            "Config file modified more recently than runtime mode override; honoring TOML buddy_mode"
        );
        return None;
    }
    load_mode_override(mode_path)
}

/// Atomically persists the daemon's runtime `buddy_mode` to its own state file without
/// touching operator-owned `autobuddy.toml`.
pub fn save_mode_override(path: &Path, mode: BuddyMode) -> Result<(), ConfigError> {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(dir).map_err(|source| ConfigError::Write {
        path: path.to_path_buf(),
        source,
    })?;

    let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|source| ConfigError::Write {
        path: path.to_path_buf(),
        source,
    })?;
    let body = toml::to_string_pretty(&ModeOverrideState { buddy_mode: mode })?;
    temp.write_all(body.as_bytes())
        .and_then(|()| temp.flush())
        .map_err(|source| ConfigError::Write {
            path: path.to_path_buf(),
            source,
        })?;
    temp.persist(path).map_err(|err| ConfigError::Write {
        path: path.to_path_buf(),
        source: err.error,
    })?;
    Ok(())
}

/// Parses a systemd `EnvironmentFile=` style key/value file as pure data (no shell execution
/// and no `$VAR` expansion), supporting quoted values that span multiple physical lines.
pub fn parse_env_file(path: &Path) -> Result<HashMap<String, String>, ConfigError> {
    let content = fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
    let mut vars = HashMap::new();
    let mut active_key: Option<String> = None;
    let mut active_quote: Option<char> = None;
    let mut active_val = String::new();

    for raw_line in content.lines() {
        if let Some(quote) = active_quote {
            active_val.push('\n');
            active_val.push_str(raw_line);
            if has_closing_quote(&active_val, quote) {
                if let Some(key) = active_key.take() {
                    vars.insert(key, decode_env_value(active_val.trim()));
                }
                active_val.clear();
                active_quote = None;
            }
            continue;
        }

        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key, raw_val)) = raw_line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let val_start = raw_val.trim_start();
        if let Some(quote) = val_start.chars().next().filter(|&c| c == '"' || c == '\'') {
            if has_closing_quote(val_start, quote) {
                vars.insert(key.to_string(), decode_env_value(val_start.trim_end()));
            } else {
                active_key = Some(key.to_string());
                active_quote = Some(quote);
                active_val.clear();
                active_val.push_str(val_start);
            }
        } else {
            vars.insert(key.to_string(), decode_env_value(val_start.trim_end()));
        }
    }

    if let Some(key) = active_key.take() {
        vars.insert(key, decode_env_value(active_val.trim()));
    }

    Ok(vars)
}

fn has_closing_quote(val: &str, quote: char) -> bool {
    let mut chars = val.chars();
    if chars.next() != Some(quote) {
        return false;
    }
    let mut escaped = false;
    for c in chars {
        if quote == '"' && escaped {
            escaped = false;
            continue;
        }
        if quote == '"' && c == '\\' {
            escaped = true;
            continue;
        }
        if c == quote {
            return true;
        }
    }
    false
}

fn decode_env_value(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return raw[1..raw.len() - 1].to_string();
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    raw.to_string()
}

/// Writes an env template file with restrictive permissions (`0600` on Unix).
pub fn write_restricted_file<P: AsRef<Path>>(path: P, contents: &str) -> std::io::Result<()> {
    let path_ref = path.as_ref();
    if let Some(parent) = path_ref.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path_ref)?;
        fs::set_permissions(path_ref, fs::Permissions::from_mode(0o600))?;
        file.write_all(contents.as_bytes())?;
        file.flush()?;
    }

    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path_ref)?;
        file.write_all(contents.as_bytes())?;
        file.flush()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn loads_legacy_config_without_auto_heal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("autobuddy.toml");
        let legacy = r#"
buddy_mode = "normal"

[telegram]
chat_id = 424242

[thresholds]
cpu_pct = 85.0
ram_pct = 90.0
disk_pct = 80.0
alert_cooldown_secs = 300

[watchers]
syshealth = true
process = true
terminal = true
build = true
sentinel = true
critical_processes = ["nginx"]

[rules]
dangerous_commands = ["rm -rf"]
block_on_match = true
"#;
        fs::write(&path, legacy).expect("write legacy config");

        let cfg = Config::load_with_env(&path, |_| None).expect("legacy config must parse cleanly");
        assert!(!cfg.healer.auto_heal);
        assert_eq!(cfg.telegram.effective_chat_ids(), vec![424242]);
        assert!(cfg.watchers.service);
    }

    #[test]
    fn save_never_writes_env_secrets_to_toml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("autobuddy.toml");
        fs::write(&path, "buddy_mode = \"normal\"\n").expect("write base config");

        let mut env = HashMap::new();
        env.insert("TELEGRAM_BOT_TOKEN", "123456:SUPER_SECRET_BOT_TOKEN");
        env.insert("MASTER_PIN", "ultra-secret-pin-9988");
        env.insert("TELEGRAM_ALLOWED_CHAT_IDS", "11111, 22222");

        let mut cfg = Config::load_with_env(&path, |k| env.get(k).map(|v| (*v).to_string()))
            .expect("load config with env");
        assert_eq!(cfg.telegram.bot_token, "123456:SUPER_SECRET_BOT_TOKEN");
        assert_eq!(cfg.telegram.master_pin, "ultra-secret-pin-9988");
        assert_eq!(cfg.telegram.effective_chat_ids(), vec![11111, 22222]);

        cfg.buddy_mode = BuddyMode::Silent;
        cfg.save(&path).expect("save updated mode");

        let saved = fs::read_to_string(&path).expect("read saved config");
        assert!(!saved.contains("SUPER_SECRET_BOT_TOKEN"));
        assert!(!saved.contains("ultra-secret-pin-9988"));
        assert!(!saved.contains("bot_token"));
        assert!(!saved.contains("master_pin"));
        assert!(
            !saved.contains("11111"),
            "env-only chat grants must never persist to TOML"
        );
        assert!(
            !saved.contains("22222"),
            "env-only chat grants must never persist to TOML"
        );
        assert!(saved.contains("buddy_mode = \"silent\""));
    }

    #[test]
    fn persist_buddy_mode_preserves_operator_edits_and_never_writes_env_grants() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("autobuddy.toml");
        let initial = r#"
buddy_mode = "normal"

[telegram]
allowed_chat_ids = [1001, 1002]

[healer]
allowed_heal_units = ["nginx", "postgresql"]
"#;
        fs::write(&path, initial).expect("write initial");

        // Operator edits disk file while daemon is running (revoking 1002 and postgresql).
        let updated_on_disk = r#"
buddy_mode = "normal"

[telegram]
allowed_chat_ids = [1001]

[healer]
allowed_heal_units = ["nginx"]
"#;
        fs::write(&path, updated_on_disk).expect("simulate operator edit");

        Config::persist_buddy_mode(&path, BuddyMode::Silent).expect("persist mode");
        let reloaded = Config::load_with_env(&path, |_| None).expect("reload");
        assert_eq!(reloaded.buddy_mode, BuddyMode::Silent);
        assert_eq!(reloaded.telegram.allowed_chat_ids, vec![1001]);
        assert_eq!(
            reloaded.healer.allowed_heal_units,
            vec!["nginx".to_string()]
        );
    }

    #[test]
    fn explicit_v1_flags_take_precedence_over_legacy_flags() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("mixed.toml");
        let mixed = r#"
[watchers]
service = false
process = true
auto_heal = true

[healer]
auto_heal = false
"#;
        fs::write(&path, mixed).expect("write mixed");

        let cfg = Config::load_with_env(&path, |_| None).expect("load mixed");
        assert!(
            !cfg.healer.auto_heal,
            "explicit healer.auto_heal = false must override legacy watchers.auto_heal = true"
        );
        assert!(
            !cfg.watchers.service,
            "explicit watchers.service = false must override legacy watchers.process = true"
        );
    }

    #[test]
    fn validate_rejects_duplicate_http_probe_names() {
        let cfg = Config {
            http_probes: vec![
                HttpProbeConfig {
                    name: "api".to_string(),
                    url: "http://127.0.0.1:8080/a".to_string(),
                    expected_status: 200,
                    timeout_secs: 5,
                },
                HttpProbeConfig {
                    name: "api".to_string(),
                    url: "http://127.0.0.1:8080/b".to_string(),
                    expected_status: 200,
                    timeout_secs: 5,
                },
            ],
            ..Config::default()
        };
        let report = cfg.validate(false);
        assert!(!report.is_valid());
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("duplicate probe name"))
        );
    }

    #[test]
    fn parse_env_file_handles_quotes_and_dollar_signs_as_pure_data() {
        let dir = tempfile::tempdir().expect("tempdir");
        let env_path = dir.path().join("autobuddy.env");
        fs::write(
            &env_path,
            "\u{feff}TELEGRAM_BOT_TOKEN=\"123:tok$HOME\\\"val\"\n# comment\nMASTER_PIN=\"abc'def$123\"\nTELEGRAM_ALLOWED_CHAT_IDS=\"11111,\n22222\"\n",
        )
        .expect("write env");

        let parsed = parse_env_file(&env_path).expect("parse env");
        assert_eq!(
            parsed.get("TELEGRAM_BOT_TOKEN").map(String::as_str),
            Some("123:tok$HOME\"val")
        );
        assert_eq!(
            parsed.get("MASTER_PIN").map(String::as_str),
            Some("abc'def$123")
        );
        assert_eq!(
            parsed.get("TELEGRAM_ALLOWED_CHAT_IDS").map(String::as_str),
            Some("11111,\n22222")
        );
    }

    #[test]
    fn env_file_validation_is_isolated_from_process_env_and_supports_multiline_allowlist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("autobuddy.toml");
        Config::default().save(&cfg_path).expect("save default");

        let complete_env = dir.path().join("complete.env");
        fs::write(
            &complete_env,
            "TELEGRAM_BOT_TOKEN=\"123:abc\"\nMASTER_PIN=\"secret-pin\"\nTELEGRAM_ALLOWED_CHAT_IDS=\"11111,\n22222\"\n",
        )
        .expect("write complete env");
        let cfg = Config::load_with_env_file(&cfg_path, Some(&complete_env)).expect("load");
        assert_eq!(cfg.telegram.effective_chat_ids(), vec![11111, 22222]);
        assert!(cfg.validate(true).is_valid());

        // Missing MASTER_PIN in env-file must fail full daemon validation, while passing outbound-only.
        let outbound_env = dir.path().join("outbound.env");
        fs::write(
            &outbound_env,
            "TELEGRAM_BOT_TOKEN=\"123:abc\"\nTELEGRAM_ALLOWED_CHAT_IDS=\"11111\"\n",
        )
        .expect("write outbound env");
        let out_cfg = Config::load_with_env_file(&cfg_path, Some(&outbound_env)).expect("load");
        assert!(!out_cfg.validate(true).is_valid());
        assert!(out_cfg.validate_outbound_telegram().is_valid());
    }

    #[test]
    fn mode_override_persists_without_modifying_operator_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("autobuddy.toml");
        let raw_original =
            "buddy_mode = \"normal\"\n[telegram]\nchat_id = 999\nallowed_chat_ids = [1001]\n";
        fs::write(&cfg_path, raw_original).expect("write config");

        let mode_path = default_mode_state_path(&cfg_path, None);
        save_mode_override(&mode_path, BuddyMode::Silent).expect("save mode override");
        assert_eq!(load_mode_override(&mode_path), Some(BuddyMode::Silent));

        // Operator's autobuddy.toml stays byte-for-byte untouched!
        assert_eq!(
            fs::read_to_string(&cfg_path).expect("read config"),
            raw_original
        );

        // Legacy chat_id stays primary destination even when allowed_chat_ids is also set.
        let cfg = Config::load_with_env(&cfg_path, |_| None).expect("load");
        assert_eq!(cfg.telegram.primary_chat_id(), Some(999));

        // Even when config or healer state is named `autobuddy.mode.toml`, mode path stays distinct.
        let colliding_cfg = dir.path().join("autobuddy.mode.toml");
        let resolved_vs_cfg =
            resolve_mode_state_path(&colliding_cfg, None).expect("resolve distinct vs cfg");
        assert!(!paths_alias(&resolved_vs_cfg, &colliding_cfg));

        let resolved_vs_healer = resolve_mode_state_path(&cfg_path, Some(&colliding_cfg))
            .expect("resolve distinct vs healer");
        assert!(!paths_alias(&resolved_vs_healer, &colliding_cfg));
        assert!(!paths_alias(&resolved_vs_healer, &cfg_path));
    }

    #[test]
    fn default_with_env_enables_no_config_outbound_notifications() {
        let mut env = HashMap::new();
        env.insert("TELEGRAM_BOT_TOKEN", "123:tok");
        env.insert("TELEGRAM_ALLOWED_CHAT_IDS", "4444");
        let cfg = Config::default_with_env_fn(|k| env.get(k).map(|v| (*v).to_string()));
        assert!(cfg.validate_outbound_telegram().is_valid());
        assert_eq!(cfg.telegram.primary_chat_id(), Some(4444));
    }

    #[test]
    fn validate_rejects_plaintext_secrets_in_toml() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("leaky.toml");
        let leaky = r#"
[telegram]
bot_token = "hardcoded-token"
master_pin = "123456"
allowed_chat_ids = [12345]
"#;
        fs::write(&path, leaky).expect("write leaky config");

        let cfg = Config::load_with_env(&path, |_| None).expect("parse leaky config");
        let report = cfg.validate(false);
        assert!(!report.is_valid());
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("telegram.bot_token"))
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("telegram.master_pin"))
        );
    }

    #[test]
    fn validate_rejects_invalid_unit_and_zero_chat_id() {
        let mut cfg = Config::default();
        cfg.telegram.allowed_chat_ids = vec![0];
        cfg.healer.allowed_heal_units = vec!["--force".to_string(), "nginx;rm -rf /".to_string()];

        let report = cfg.validate(true);
        assert!(!report.is_valid());
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("must not contain 0"))
        );
        assert!(report.errors.iter().any(|e| e.contains("--force")));
        assert!(report.errors.iter().any(|e| e.contains("nginx;rm -rf /")));
    }

    #[test]
    fn newer_toml_edit_supersedes_older_runtime_mode_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("autobuddy.toml");
        let mode_path = dir.path().join("autobuddy.mode.toml");

        let cfg = Config {
            buddy_mode: BuddyMode::Normal,
            ..Default::default()
        };
        cfg.save(&cfg_path).expect("save initial config");
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Runtime Telegram /mode change writes sidecar after config creation -> override applies.
        save_mode_override(&mode_path, BuddyMode::Silent).expect("save mode override");
        assert_eq!(
            load_effective_mode_override(&mode_path, &cfg_path),
            Some(BuddyMode::Silent)
        );

        // Operator later edits autobuddy.toml -> strictly newer config mtime supersedes override.
        std::thread::sleep(std::time::Duration::from_millis(50));
        cfg.save(&cfg_path).expect("operator re-saves config");
        assert_eq!(load_effective_mode_override(&mode_path, &cfg_path), None);
    }
}
