#!/usr/bin/env bash
set -euo pipefail

REPO="SrivarsanK/autobuddy"
INSTALL_BIN="/usr/local/bin/autobuddy"
CONFIG_DIR="/etc/autobuddy"
CONFIG_FILE="${CONFIG_DIR}/autobuddy.toml"
ENV_FILE="${CONFIG_DIR}/autobuddy.env"
SERVICE_FILE="/etc/systemd/system/autobuddy.service"
FROM_SOURCE=false
VERSION="latest"
TMP_DIR=""

cleanup() {
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

for arg in "$@"; do
  case "$arg" in
    --from-source) FROM_SOURCE=true ;;
    --version=*) VERSION="${arg#*=}" ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--from-source] [--version=v1.0.0]" >&2
      exit 1
      ;;
  esac
done

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: scripts/install.sh targets Linux systemd hosts." >&2
  echo "Use 'cargo install --path .' or download a release binary for other platforms." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
STAGED_BIN="${TMP_DIR}/autobuddy"
STAGED_SERVICE="${TMP_DIR}/autobuddy.service"

stage_release() {
  if [[ "$FROM_SOURCE" == "true" ]]; then
    echo "Building autobuddy from source..."
    cargo build --release --locked
    cp target/release/autobuddy "$STAGED_BIN"
    if [[ ! -f "autobuddy.service" ]]; then
      echo "Error: autobuddy.service not found in current checkout." >&2
      exit 1
    fi
    cp autobuddy.service "$STAGED_SERVICE"
    chmod 0755 "$STAGED_BIN"
    return
  fi

  local arch target asset base_url
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) target="x86_64-unknown-linux-musl" ;;
    aarch64|arm64) target="aarch64-unknown-linux-musl" ;;
    *)
      echo "Unsupported architecture '$arch'. Re-run with --from-source." >&2
      exit 1
      ;;
  esac

  asset="autobuddy-${target}.tar.gz"
  if [[ "$VERSION" == "latest" ]]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  echo "Downloading ${asset}..."
  curl -fsSL "${base_url}/${asset}" -o "${TMP_DIR}/${asset}"
  curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

  echo "Verifying SHA-256 checksum..."
  (cd "$TMP_DIR" && grep " ${asset}\$" SHA256SUMS.txt | sha256sum -c -)

  tar -xzf "${TMP_DIR}/${asset}" -C "$TMP_DIR"
  chmod 0755 "$STAGED_BIN"

  if [[ ! -f "$STAGED_SERVICE" ]]; then
    if [[ "$VERSION" == "latest" ]]; then
      echo "Error: release archive ${asset} did not include autobuddy.service. Pass --version=<tag> or --from-source." >&2
      exit 1
    fi
    curl -fsSL "https://raw.githubusercontent.com/${REPO}/${VERSION}/autobuddy.service" -o "$STAGED_SERVICE"
  fi
}

escape_env_double_quoted() {
  local val="$1"
  val="${val//\\/\\\\}"
  val="${val//\"/\\\"}"
  printf '"%s"' "$val"
}

echo "Staging autobuddy release..."
stage_release

# Preflight existing configuration BEFORE modifying the active binary or systemd unit.
if [[ -f "$CONFIG_FILE" ]]; then
  if grep -Eq '^[[:space:]]*(bot_token|master_pin)[[:space:]]*=' "$CONFIG_FILE"; then
    echo "Error: legacy plaintext secrets detected in ${CONFIG_FILE}." >&2
    echo "Move bot_token and master_pin into ${ENV_FILE} (mode 0600) and remove them from ${CONFIG_FILE} before upgrading." >&2
    echo "Existing installation was NOT modified." >&2
    exit 1
  fi
fi

sudo mkdir -p "$CONFIG_DIR" /var/lib/autobuddy

if [[ ! -f "$CONFIG_FILE" ]]; then
  read -r -p "Enter authorized Telegram Chat ID (numeric): " TELEGRAM_CHAT_ID
  if [[ ! "$TELEGRAM_CHAT_ID" =~ ^-?[1-9][0-9]*$ ]]; then
    echo "Error: Telegram Chat ID must be a non-zero integer." >&2
    exit 1
  fi
  sudo tee "$CONFIG_FILE" > /dev/null <<EOF
buddy_mode = "normal"

[telegram]
allowed_chat_ids = [${TELEGRAM_CHAT_ID}]

[thresholds]
cpu_pct = 85.0
ram_pct = 90.0
disk_pct = 80.0
alert_cooldown_secs = 300

[watchers]
syshealth = true
syshealth_interval_secs = 30
disk_mounts = ["/"]
service = true
service_interval_secs = 10
critical_processes = []
systemd_units = []
auth_log = false
auth_log_path = "/var/log/auth.log"

[healer]
auto_heal = false
allowed_heal_units = []
max_restarts = 3
window_secs = 900
base_backoff_secs = 30
max_backoff_secs = 300
command_timeout_secs = 15
verify_delay_secs = 5
state_path = "/var/lib/autobuddy/healer-state.toml"

[rules]
dangerous_commands = ["rm -rf", "dd if=", "mkfs", ":(){:|:&};:"]
block_on_match = true
EOF
  sudo chmod 0644 "$CONFIG_FILE"
  echo "Wrote config to ${CONFIG_FILE}"
fi

if [[ ! -f "$ENV_FILE" ]]; then
  read -r -s -p "Enter Telegram Bot Token: " TELEGRAM_TOKEN
  echo
  read -r -s -p "Enter Master PIN (min 6 chars): " MASTER_PIN
  echo

  TOKEN_QUOTED="$(escape_env_double_quoted "$TELEGRAM_TOKEN")"
  PIN_QUOTED="$(escape_env_double_quoted "$MASTER_PIN")"

  sudo install -m 0600 /dev/null "$ENV_FILE"
  sudo tee "$ENV_FILE" > /dev/null <<EOF
TELEGRAM_BOT_TOKEN=${TOKEN_QUOTED}
MASTER_PIN=${PIN_QUOTED}
RUST_LOG=autobuddy=info
EOF
  sudo chmod 0600 "$ENV_FILE"
  echo "Wrote restricted secrets file (mode 0600) to ${ENV_FILE}"
fi

echo "Validating staged binary and configuration (pure data env-file parse, no shell eval)..."
sudo "$STAGED_BIN" validate --config "$CONFIG_FILE" --env-file "$ENV_FILE" --require-telegram

echo "Installing validated binary and systemd unit with rollback protection..."
BACKUP_DIR="${TMP_DIR}/backup"
mkdir -p "$BACKUP_DIR"
HAD_OLD_BIN=false
HAD_OLD_UNIT=false
if [[ -f "$INSTALL_BIN" ]]; then
  cp -p "$INSTALL_BIN" "${BACKUP_DIR}/autobuddy"
  HAD_OLD_BIN=true
fi
if [[ -f "$SERVICE_FILE" ]]; then
  cp -p "$SERVICE_FILE" "${BACKUP_DIR}/autobuddy.service"
  HAD_OLD_UNIT=true
fi

rollback_install() {
  local rc=0
  echo "Installation activation failed; rolling back previous binary and unit..." >&2
  if [[ "$HAD_OLD_BIN" == "true" ]]; then
    if ! sudo install -m 0755 "${BACKUP_DIR}/autobuddy" "$INSTALL_BIN"; then
      echo "Error: failed to restore ${INSTALL_BIN}" >&2
      rc=1
    fi
  else
    sudo rm -f "$INSTALL_BIN" || rc=1
  fi
  if [[ "$HAD_OLD_UNIT" == "true" ]]; then
    if ! sudo install -m 0644 "${BACKUP_DIR}/autobuddy.service" "$SERVICE_FILE"; then
      echo "Error: failed to restore ${SERVICE_FILE}" >&2
      rc=1
    fi
  else
    sudo rm -f "$SERVICE_FILE" || rc=1
  fi
  if ! sudo systemctl daemon-reload; then
    echo "Error: failed to reload systemd during rollback" >&2
    rc=1
  fi
  return "$rc"
}

trap 'rollback_install; cleanup; exit 130' INT TERM

if ! (
  sudo install -m 0755 "$STAGED_BIN" "$INSTALL_BIN" \
    && sudo install -m 0644 "$STAGED_SERVICE" "$SERVICE_FILE" \
    && sudo systemctl daemon-reload \
    && sudo systemctl enable autobuddy
); then
  rollback_install || echo "Warning: rollback encountered errors; inspect ${INSTALL_BIN} and ${SERVICE_FILE}" >&2
  exit 1
fi

trap cleanup EXIT INT TERM

echo "Installation complete."
echo "Start daemon: sudo systemctl start autobuddy"
echo "Inspect logs: journalctl -u autobuddy -f"
