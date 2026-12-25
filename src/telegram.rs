use crate::auth::{AuthGuard, PinVerdict};
use crate::event::{Event, Severity};
use crate::telemetry::{SystemSnapshot, collect_one_shot_snapshot};
use std::sync::Arc;
use teloxide::prelude::*;
use teloxide::types::ParseMode;
use teloxide::utils::command::BotCommands;
use teloxide::utils::markdown::escape as md_escape;
use tokio::sync::{Mutex, mpsc};
use tracing::warn;

#[allow(unreachable_code)]
mod bot_commands {
    use teloxide::utils::command::BotCommands;

    #[derive(BotCommands, Clone)]
    #[command(
        rename_rule = "lowercase",
        description = "Supported autobuddy commands:"
    )]
    pub enum Command {
        #[command(description = "Display this help message.")]
        Help,
        #[command(description = "Check whether autobuddy is online.")]
        Ping,
        #[command(description = "Show live CPU, RAM, Disk, and uptime status.")]
        Status,
        #[command(
            description = "Change alert verbosity: /mode <pin> <silent|normal|chatty>",
            parse_with = "split"
        )]
        Mode { pin: String, name: String },
        #[command(
            description = "Manually restart an allowlisted unit: /heal <pin> <unit>",
            parse_with = "split"
        )]
        Heal { pin: String, name: String },
    }
}

pub use bot_commands::Command;

/// Maximum text length permitted by Telegram Bot API sendMessage (4096 UTF-16 code units).
pub const TELEGRAM_MAX_MESSAGE_CHARS: usize = 4096;

#[derive(Clone)]
pub struct TelegramBot {
    bot: Bot,
    chat_id: ChatId,
}

impl TelegramBot {
    pub fn new(token: &str, chat_id: i64) -> Self {
        Self {
            bot: Bot::new(token),
            chat_id: ChatId(chat_id),
        }
    }

    pub fn bot(&self) -> Bot {
        self.bot.clone()
    }

    pub fn chat_id(&self) -> ChatId {
        self.chat_id
    }

    pub async fn send_alert(&self, message: &str, severity: Severity) -> anyhow::Result<()> {
        let prefix = match severity {
            Severity::Critical => "[CRITICAL] ",
            Severity::Warning => "[WARNING] ",
            Severity::Info => "[INFO] ",
        };

        let full_msg = format_bounded_alert(prefix, message, TELEGRAM_MAX_MESSAGE_CHARS);
        self.bot.send_message(self.chat_id, full_msg).await?;
        Ok(())
    }

    /// Returns `true` only when `err` represents a confirmed permanent Telegram Bot API
    /// client rejection (e.g. invalid chat, blocked bot, malformed entities). Network errors,
    /// HTTP 429 RetryAfter, I/O errors, and unknown API errors return `false` so callers
    /// retain alerts for retry after transient connectivity recovery.
    pub fn is_permanent_rejection(err: &anyhow::Error) -> bool {
        matches!(
            err.downcast_ref::<teloxide::RequestError>(),
            Some(teloxide::RequestError::Api(api_err))
                if !matches!(api_err, teloxide::ApiError::Unknown(_))
        )
    }

    pub async fn verify_credentials(&self) -> anyhow::Result<String> {
        let me = self.bot.get_me().await?;
        Ok(me.username().to_string())
    }

    pub async fn handle_command(
        bot: Bot,
        msg: Message,
        cmd: Command,
        tx: &mpsc::Sender<Event>,
        auth: Arc<Mutex<AuthGuard>>,
        disk_mounts: Arc<Vec<String>>,
    ) -> ResponseResult<()> {
        let incoming_chat_id = msg.chat.id.0;

        // Hard authorization gate: silently drop commands from any non-allowlisted chat ID.
        {
            let guard = auth.lock().await;
            if !guard.is_chat_authorized(incoming_chat_id) {
                warn!(
                    chat_id = incoming_chat_id,
                    "Dropped Telegram command from unauthorized chat_id"
                );
                return Ok(());
            }
        }

        match cmd {
            Command::Help => {
                bot.send_message(msg.chat.id, Command::descriptions().to_string())
                    .await?;
            }
            Command::Ping => {
                bot.send_message(msg.chat.id, "autobuddy is online and monitoring.")
                    .await?;
            }
            Command::Status => {
                let mounts = Arc::clone(&disk_mounts);
                let snapshot_res =
                    tokio::task::spawn_blocking(move || collect_one_shot_snapshot(&mounts)).await;
                match snapshot_res {
                    Ok(Ok(snapshot)) => {
                        let status_md = format_status_markdown(&snapshot);
                        bot.send_message(msg.chat.id, status_md)
                            .parse_mode(ParseMode::MarkdownV2)
                            .await?;
                    }
                    _ => {
                        bot.send_message(msg.chat.id, "Failed to collect system telemetry.")
                            .await?;
                    }
                }
            }
            Command::Mode { pin, name } => {
                let verdict = {
                    let mut guard = auth.lock().await;
                    guard.verify_pin(incoming_chat_id, &pin)
                };
                match verdict {
                    PinVerdict::Accepted => {
                        let _ = tx.send(Event::ModeChange { name: name.clone() }).await;
                        let reply = format_mode_ack_markdown(&name);
                        bot.send_message(msg.chat.id, reply)
                            .parse_mode(ParseMode::MarkdownV2)
                            .await?;
                    }
                    other => {
                        bot.send_message(msg.chat.id, format_pin_rejection(&other))
                            .await?;
                    }
                }
            }
            Command::Heal { pin, name } => {
                let verdict = {
                    let mut guard = auth.lock().await;
                    guard.verify_pin(incoming_chat_id, &pin)
                };
                match verdict {
                    PinVerdict::Accepted => {
                        let _ = tx.send(Event::HealRequest { name: name.clone() }).await;
                        let reply = format_heal_ack_markdown(&name);
                        bot.send_message(msg.chat.id, reply)
                            .parse_mode(ParseMode::MarkdownV2)
                            .await?;
                    }
                    other => {
                        bot.send_message(msg.chat.id, format_pin_rejection(&other))
                            .await?;
                    }
                }
            }
        }

        Ok(())
    }
}

pub fn format_status_markdown(snapshot: &SystemSnapshot) -> String {
    let days = snapshot.uptime_secs / 86_400;
    let hours = (snapshot.uptime_secs % 86_400) / 3_600;
    let minutes = (snapshot.uptime_secs % 3_600) / 60;

    let uptime = md_escape(&format!("{days}d {hours}h {minutes}m"));
    let cpu = md_escape(&format!("{:.1}%", snapshot.cpu_pct));
    let ram = md_escape(&format!(
        "{:.1}% ({}/{} MiB)",
        snapshot.ram_pct,
        snapshot.ram_used_bytes / 1024 / 1024,
        snapshot.ram_total_bytes / 1024 / 1024
    ));
    let disk_mount = snapshot.max_disk_mount.as_deref().unwrap_or("n/a");
    let disk = md_escape(&format!("{:.1}% ({disk_mount})", snapshot.max_disk_pct));

    format!(
        "*System Status*\n\n\
         *Uptime:* {uptime}\n\
         *CPU:* {cpu}\n\
         *RAM:* {ram}\n\
         *Disk:* {disk}"
    )
}

pub fn format_mode_ack_markdown(mode_name: &str) -> String {
    let escaped = md_escape(mode_name);
    format!("Mode update requested: *{escaped}*")
}

pub fn format_heal_ack_markdown(unit_name: &str) -> String {
    let escaped = md_escape(unit_name);
    format!("Heal authorization received for *{escaped}*\\.")
}

pub fn format_bounded_alert(prefix: &str, message: &str, max_utf16_units: usize) -> String {
    const SUFFIX: &str = "\n...[truncated]";
    let combined = format!("{prefix}{message}");
    if combined.encode_utf16().count() <= max_utf16_units {
        return combined;
    }

    let suffix_units = SUFFIX.encode_utf16().count();
    let budget = max_utf16_units.saturating_sub(suffix_units);
    let mut out = String::new();
    let mut used = 0usize;
    for ch in combined.chars() {
        let len = ch.len_utf16();
        if used + len > budget {
            break;
        }
        out.push(ch);
        used += len;
    }
    if max_utf16_units >= suffix_units {
        out.push_str(SUFFIX);
    }
    out
}

pub fn format_pin_rejection(verdict: &PinVerdict) -> String {
    match verdict {
        PinVerdict::Invalid { remaining_attempts } => {
            format!("Access denied: invalid Master PIN ({remaining_attempts} attempts remaining).")
        }
        PinVerdict::LockedOut { retry_after_secs } => {
            format!(
                "Access temporarily locked due to failed PIN attempts. Retry in {retry_after_secs}s."
            )
        }
        PinVerdict::UnauthorizedChat => "Unauthorized chat.".to_string(),
        PinVerdict::Accepted => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::DiskSnapshot;

    #[test]
    fn markdown_v2_escapes_special_characters_in_unit_names_and_status() {
        let heal_msg = format_heal_ack_markdown("my_app-1.service");
        assert!(heal_msg.contains(r"my\_app\-1\.service"));

        let mode_msg = format_mode_ack_markdown("silent+mode[1]");
        assert!(mode_msg.contains(r"silent\+mode\[1\]"));

        let snap = SystemSnapshot {
            cpu_pct: 23.4,
            ram_used_bytes: 512 * 1024 * 1024,
            ram_total_bytes: 2048 * 1024 * 1024,
            ram_pct: 25.0,
            max_disk_pct: 61.5,
            max_disk_mount: Some("/var/lib_data".to_string()),
            disks: vec![DiskSnapshot {
                mount_point: "/var/lib_data".to_string(),
                used_bytes: 615,
                total_bytes: 1000,
                used_pct: 61.5,
            }],
            uptime_secs: 90_060,
        };
        let status = format_status_markdown(&snap);
        assert!(status.contains(r"23\.4%"));
        assert!(status.contains(r"/var/lib\_data"));
    }

    #[test]
    fn bounded_alert_enforces_telegram_4096_limit() {
        let huge = "x".repeat(10_000);
        let bounded = format_bounded_alert("[CRITICAL] ", &huge, TELEGRAM_MAX_MESSAGE_CHARS);
        assert!(bounded.encode_utf16().count() <= TELEGRAM_MAX_MESSAGE_CHARS);
        assert!(bounded.starts_with("[CRITICAL] "));
        assert!(bounded.ends_with("...[truncated]"));
    }
}
