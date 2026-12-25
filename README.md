# autobuddy

![autobuddy Hero](assets/readme/hero.png)

> Lean, single-binary Rust server watchdog, command wrapper, and allowlisted self-healer with locked-down Telegram ChatOps.

`autobuddy` monitors CPU, RAM, real disk mount usage, local processes, `systemd` units, HTTP `/healthz` endpoints, and SSH auth logs with minimal memory overhead, while giving you a hardened Telegram control plane to check host health or trigger allowlisted service restarts from your phone.

## Key Capabilities (v1.0)

- **Real Resource Telemetry:** Targeted `sysinfo` polling for CPU, RAM, and actual mounted disk utilization (`sysinfo::Disks`) without expensive full-system scans.
- **Cross-Platform Service & HTTP Watchers:** Tracks local processes, async `systemd` unit states (`systemctl is-active --quiet`), non-redirecting HTTP health probes with strict timeouts, and optional outbound dead-man's-switch heartbeats (e.g. Healthchecks.io).
- **Non-Destructive SSH Log Tailer:** Rotation- and truncation-aware reader for `/var/log/auth.log` using safe regex matching, retaining an open file handle across logrotate renames and buffering partial lines across polls. Never modifies or deletes log files.
- **Allowlisted Self-Healing with Circuit Breaker:** `auto_heal` defaults to `false`. Both auto-heal and `/heal <pin> <unit>` enforce strict unit-name validation (`^[a-zA-Z0-9][a-zA-Z0-9@_.:-]{0,127}$`), an explicit `healer.allowed_heal_units` allowlist, async non-blocking execution with timeouts, exponential backoff, max-restarts circuit breaker, automatic deferred retry after cooldown expiry, and atomic fail-closed state persistence across daemon restarts.
- **Hardened Telegram Control Plane:** Strict `allowed_chat_ids` allowlist drops every unauthorized chat silently, Master PIN verification uses constant-time SHA-256 comparison (`subtle`) with 5-attempt brute-force lockout, secrets and env-only chat grants are never written back to `autobuddy.toml`, mode changes preserve operator edits on disk, outbound alerts are bounded to Telegram's 4096-character limit, and dynamic MarkdownV2 output is escaped cleanly.
- **Command Wrapper (`autobuddy watch -- <cmd>`):** Wraps long builds, backups, or scripts with dangerous-command rules, scrubbed Autobuddy credentials in child environments, raw-byte streaming (non-UTF-8 safe, bounded memory even without newlines), process-tree termination on `--timeout`, exit-code preservation, error diagnosis hints, and privacy-preserving `--notify` Telegram summaries (omits args, working directory, and output tail unless `--notify-include-output` is passed).

## Security Model

1. **Zero Secret Persistence:** `TELEGRAM_BOT_TOKEN` and `MASTER_PIN` are read only from environment variables (or a `0600` `.env` / `/etc/autobuddy/autobuddy.env` file). `Config::save()` never serializes secrets or env-only `TELEGRAM_ALLOWED_CHAT_IDS` into `autobuddy.toml`, and `autobuddy validate` rejects configs containing plaintext secrets.
2. **Fail-Closed Authorization:** Every Telegram command (`/help`, `/ping`, `/status`, `/mode`, `/heal`) requires `msg.chat.id` to be present in `allowed_chat_ids`, legacy `chat_id`, or `TELEGRAM_ALLOWED_CHAT_IDS`. `/mode` and `/heal` additionally require constant-time PIN verification with lockout after 5 failures.
   - **Proactive Alert Destination Precedence:** Outbound proactive alerts are delivered to the first non-zero chat ID in this exact order: (1) legacy numeric `chat_id` in `autobuddy.toml`, (2) the first entry in `allowed_chat_ids` in `autobuddy.toml`, and (3) the first entry in `TELEGRAM_ALLOWED_CHAT_IDS`. Because a non-empty TOML `allowed_chat_ids` list takes precedence over `TELEGRAM_ALLOWED_CHAT_IDS`, place your intended alert destination first in `allowed_chat_ids` (with legacy `chat_id` removed), or leave `allowed_chat_ids` empty and place it first in `TELEGRAM_ALLOWED_CHAT_IDS`.
   - **v0.1 Upgrade & Chat Revocation:** `TELEGRAM_CHAT_ID` is not read by the v1.0 configuration overlay (migrate it into `TELEGRAM_ALLOWED_CHAT_IDS`, `allowed_chat_ids`, or TOML `chat_id`). To revoke a chat ID: first configure a replacement chat ID in `allowed_chat_ids` or `TELEGRAM_ALLOWED_CHAT_IDS` if it is the only configured chat (otherwise startup validation fails), then remove the revoked ID from every grant (`chat_id` and `allowed_chat_ids` in `autobuddy.toml`, plus `TELEGRAM_ALLOWED_CHAT_IDS` in `/etc/autobuddy/autobuddy.env`, `.env`, or your process environment). Because configuration and environment variables are loaded once at startup, apply the change by running `sudo systemctl restart autobuddy` (systemd) or restarting `autobuddy run` with the updated environment/`.env` (direct host process); for **Docker** deployments, `docker restart` reuses the original container environment and does not reload `.env`, so stop the running container and create a new one with `docker run --rm --env-file .env -v "$(pwd)/config:/etc/autobuddy" autobuddy:local` (see **Docker Usage** below).
3. **No Arbitrary Shell Execution:** Healing executes `systemctl restart -- <unit>` directly via `tokio::process::Command` without a shell, strictly restricted to validated names inside `healer.allowed_heal_units`.
4. **Memory Safety:** Built with `#![forbid(unsafe_code)]` on Rust Edition 2024.

## Quick Start

### Option 1: Build & Install from Source

```bash
git clone https://github.com/SrivarsanK/autobuddy.git
cd autobuddy
cargo install --path . --locked
```

If you prefer not to install onto `PATH`, build with `cargo build --release --locked` and invoke `./target/release/autobuddy` directly.

### Option 2: Linux systemd Installer

```bash
chmod +x scripts/install.sh
./scripts/install.sh --from-source
# Or download prebuilt checksummed release binaries once a tag is published:
./scripts/install.sh
```

### Initialize & Validate Configuration

In a **fresh directory** without an existing config, generate both `autobuddy.toml` and a mode-`0600` `.env` template:

```bash
autobuddy init
```

In a **cloned repository checkout** (which already ships `autobuddy.toml`), create `.env` while keeping the shipped config (note: passing `--force` to `autobuddy init` overwrites existing files):

```bash
cp .env.example .env && chmod 600 .env
```

Fill `TELEGRAM_BOT_TOKEN`, `MASTER_PIN`, and `TELEGRAM_ALLOWED_CHAT_IDS` in `.env`, then validate and inspect:

```bash
# Validate configuration and security posture (optionally pass --env-file .env)
autobuddy validate --config autobuddy.toml

# Run local host diagnostics and live status snapshot
autobuddy doctor --config autobuddy.toml
autobuddy status --config autobuddy.toml

# Run a single non-networked dry-run pass (skips HTTP probes and Telegram)
autobuddy run --dry-run --config autobuddy.toml

# Wrap any build or operational command
autobuddy watch -- cargo test
# Minimal failure summary (program name, exit code, duration; pass --notify-include-output to include args/tail)
autobuddy watch --notify --timeout 1800 -- ./scripts/backup.sh
```

### Start the Daemon

```bash
# Ensure TELEGRAM_BOT_TOKEN, MASTER_PIN, and allowed_chat_ids are set
autobuddy validate --config autobuddy.toml --require-telegram
autobuddy run --config autobuddy.toml
```

## Telegram Commands

| Command | Auth Required | Behavior |
|---|---|---|
| `/help` | Authorized `chat_id` | Lists supported bot commands |
| `/ping` | Authorized `chat_id` | Confirms daemon liveness |
| `/status` | Authorized `chat_id` | Reports uptime, CPU, RAM, and max disk usage |
| `/mode <pin> <silent\|normal\|chatty>` | Authorized `chat_id` + Master PIN | Updates and persists alert verbosity without touching secrets or allowlist edits |
| `/heal <pin> <unit>` | Authorized `chat_id` + Master PIN + Allowlist | Restarts an allowlisted systemd unit under circuit-breaker limits |

## Docker Usage

Container builds use a multi-stage `rust:1.97-slim-bookworm` + `gcr.io/distroless/cc-debian12:nonroot` image with `/etc/autobuddy` owned by `nonroot` so atomic `/mode` updates and state files work cleanly. Mount a writable host directory containing `autobuddy.toml` (writable by UID `65532`) rather than a read-only single-file mount:

```bash
mkdir -p config && cp autobuddy.toml config/autobuddy.toml
docker build -t autobuddy:local .
docker run --rm --env-file .env \
  -v "$(pwd)/config:/etc/autobuddy" \
  autobuddy:local
```

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

## License

Licensed under the [Apache License 2.0](LICENSE).
