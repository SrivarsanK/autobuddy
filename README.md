# autobuddy

![autobuddy Hero](assets/readme/hero.png)

> Lean, single-binary Rust server watchdog, command wrapper, and allowlisted self-healer with locked-down Telegram ChatOps.

`autobuddy` monitors CPU, RAM, real disk mount usage, local processes, `systemd` units, HTTP `/healthz` endpoints, and SSH auth logs with minimal memory overhead, while giving you a hardened Telegram control plane to check host health or trigger allowlisted service restarts from your phone.

## Key Capabilities (v1.0)

- **Real Resource Telemetry:** Targeted `sysinfo` polling for CPU, RAM, and actual mounted disk utilization (`sysinfo::Disks`) without expensive full-system scans.
- **Cross-Platform Service & HTTP Watchers:** Tracks local processes, async `systemd` unit states (`systemctl is-active --quiet`), HTTP health probes with strict timeouts, and optional outbound dead-man's-switch heartbeats (e.g. Healthchecks.io).
- **Non-Destructive SSH Log Tailer:** Rotation- and truncation-aware reader for `/var/log/auth.log` using safe regex matching. Never modifies or deletes log files.
- **Allowlisted Self-Healing with Circuit Breaker:** `auto_heal` defaults to `false`. Both auto-heal and `/heal <pin> <unit>` enforce strict unit-name validation (`^[a-zA-Z0-9][a-zA-Z0-9@_.:-]{0,127}$`), an explicit `healer.allowed_heal_units` allowlist, async non-blocking execution with timeouts, exponential backoff, max-restarts circuit breaker, and persisted cooldown state across daemon restarts.
- **Hardened Telegram Control Plane:** Strict `allowed_chat_ids` allowlist drops every unauthorized chat silently, Master PIN verification uses constant-time SHA-256 comparison (`subtle`) with 5-attempt brute-force lockout, secrets are never written back to `autobuddy.toml` (`#[serde(skip_serializing)]`), and dynamic MarkdownV2 output is escaped cleanly.
- **Command Wrapper (`autobuddy watch -- <cmd>`):** Wraps long builds, backups, or scripts with dangerous-command rules, live output streaming, bounded tail capture, exit-code preservation, error diagnosis hints, and optional Telegram alerting.

## Security Model

1. **Zero Secret Persistence:** `TELEGRAM_BOT_TOKEN` and `MASTER_PIN` are read only from environment variables (or a `0600` `.env` / `/etc/autobuddy/autobuddy.env` file). `Config::save()` never serializes secrets back into `autobuddy.toml`, and `autobuddy validate` rejects configs containing plaintext secrets.
2. **Fail-Closed Authorization:** Every Telegram command (`/help`, `/ping`, `/status`, `/mode`, `/heal`) requires `msg.chat.id` to be present in `allowed_chat_ids` (or `TELEGRAM_ALLOWED_CHAT_IDS`). `/mode` and `/heal` additionally require constant-time PIN verification with lockout after 5 failures.
3. **No Arbitrary Shell Execution:** Healing executes `systemctl restart -- <unit>` directly via `tokio::process::Command` without a shell, strictly restricted to validated names inside `healer.allowed_heal_units`.
4. **Memory Safety:** Built with `#![forbid(unsafe_code)]` on Rust Edition 2024.

## Quick Start

### Option 1: Build from Source

```bash
git clone https://github.com/SrivarsanK/autobuddy.git
cd autobuddy
cargo build --release --locked
```

### Option 2: Linux systemd Installer

```bash
chmod +x scripts/install.sh
./scripts/install.sh --from-source
# Or download prebuilt checksummed release binaries once a tag is published:
./scripts/install.sh
```

### Initialize & Validate Configuration

```bash
# Generate a clean autobuddy.toml and mode-0600 .env template
autobuddy init

# Edit .env with TELEGRAM_BOT_TOKEN, MASTER_PIN, and TELEGRAM_ALLOWED_CHAT_IDS
# Validate configuration and security posture
autobuddy validate --config autobuddy.toml

# Run local host diagnostics and live status snapshot
autobuddy doctor --config autobuddy.toml
autobuddy status --config autobuddy.toml

# Run a single non-networked dry-run pass
autobuddy run --dry-run --config autobuddy.toml

# Wrap any build or operational command
autobuddy watch -- cargo test
autobuddy watch --notify -- ./scripts/backup.sh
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
| `/mode <pin> <silent\|normal\|chatty>` | Authorized `chat_id` + Master PIN | Updates and persists alert verbosity without writing secrets |
| `/heal <pin> <unit>` | Authorized `chat_id` + Master PIN + Allowlist | Restarts an allowlisted systemd unit under circuit-breaker limits |

## Docker Usage

Container builds use a multi-stage `rust:1.97-slim-bookworm` + `gcr.io/distroless/cc-debian12:nonroot` image for HTTP probe, process, and command-wrapper deployments:

```bash
docker build -t autobuddy:local .
docker run --rm --env-file .env \
  -v "$(pwd)/autobuddy.toml:/etc/autobuddy/autobuddy.toml:ro" \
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
