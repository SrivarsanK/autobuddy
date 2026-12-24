#!/usr/bin/env bash
set -euo pipefail

REPO="SrivarsanK/autobuddy"
INSTALL_BIN="/usr/local/bin/autobuddy"
CONFIG_DIR="/etc/autobuddy"
CONFIG_FILE="${CONFIG_DIR}/autobuddy.toml"
ENV_FILE="${CONFIG_DIR}/autobuddy.env"
SERVICE_FILE="/etc/systemd/system/autobuddy.service"
ROLLBACK_DIR="/var/lib/autobuddy/install-rollback"
ROLLBACK_META="${ROLLBACK_DIR}/state.env"
FROM_SOURCE=false
ROLLBACK_ONLY=false
VERSION="latest"
TMP_DIR=""
WAS_ACTIVE=false
CUTOVER_STARTED=false

cleanup() {
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

for arg in "$@"; do
  case "$arg" in
    --from-source) FROM_SOURCE=true ;;
    --rollback) ROLLBACK_ONLY=true ;;
    --version=*) VERSION="${arg#*=}" ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--from-source] [--version=v1.0.0] [--rollback]" >&2
      exit 1
      ;;
  esac
done

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Error: scripts/install.sh targets Linux systemd hosts." >&2
  echo "Use 'cargo install --path .' or download a release binary for other platforms." >&2
  exit 1
fi

restore_from_durable_backup() {
  local rc=0
  if ! sudo test -f "$ROLLBACK_META"; then
    echo "No durable rollback record found at ${ROLLBACK_META}." >&2
    return 1
  fi

  local old_bin_kind="none" old_bin_link="" old_unit_kind="none" old_unit_link="" old_was_active="false"
  while IFS='=' read -r key val; do
    case "$key" in
      OLD_BIN_KIND) old_bin_kind="$val" ;;
      OLD_BIN_LINK) old_bin_link="$val" ;;
      OLD_UNIT_KIND) old_unit_kind="$val" ;;
      OLD_UNIT_LINK) old_unit_link="$val" ;;
      WAS_ACTIVE) old_was_active="$val" ;;
    esac
  done < <(sudo cat "$ROLLBACK_META")

  echo "Rolling back autobuddy installation from durable record ${ROLLBACK_DIR}..." >&2

  # Restore unit and reload systemd BEFORE restoring binary so systemd always holds
  # the unit definition matching the restored binary.
  case "$old_unit_kind" in
    symlink)
      if ! sudo ln -sfn "$old_unit_link" "$SERVICE_FILE"; then
        echo "Error: failed to restore symlink ${SERVICE_FILE} -> ${old_unit_link}" >&2
        rc=1
      fi
      ;;
    file)
      if ! (sudo install -m 0644 "${ROLLBACK_DIR}/autobuddy.service" "${SERVICE_FILE}.rollback" \
        && sudo mv -f "${SERVICE_FILE}.rollback" "$SERVICE_FILE"); then
        echo "Error: failed to restore ${SERVICE_FILE}" >&2
        rc=1
      fi
      ;;
    none)
      sudo rm -f "$SERVICE_FILE" || rc=1
      ;;
  esac

  if ! sudo systemctl daemon-reload; then
    echo "Error: failed to reload systemd during rollback" >&2
    rc=1
  fi

  case "$old_bin_kind" in
    symlink)
      if ! sudo ln -sfn "$old_bin_link" "$INSTALL_BIN"; then
        echo "Error: failed to restore symlink ${INSTALL_BIN} -> ${old_bin_link}" >&2
        rc=1
      fi
      ;;
    file)
      if ! (sudo install -m 0755 "${ROLLBACK_DIR}/autobuddy" "${INSTALL_BIN}.rollback" \
        && sudo mv -f "${INSTALL_BIN}.rollback" "$INSTALL_BIN"); then
        echo "Error: failed to restore ${INSTALL_BIN}" >&2
        rc=1
      fi
      ;;
    none)
      sudo rm -f "$INSTALL_BIN" || rc=1
      ;;
  esac

  sudo rm -f "${SERVICE_FILE}.new" "${INSTALL_BIN}.new" "${SERVICE_FILE}.rollback" "${INSTALL_BIN}.rollback"

  if [[ "$old_was_active" == "true" && "$old_unit_link" != "/dev/null" ]]; then
    if ! sudo systemctl start autobuddy; then
      echo "Error: failed to restart previous autobuddy service during rollback" >&2
      rc=1
    fi
  fi

  if [[ "$rc" -eq 0 ]]; then
    sudo rm -rf "$ROLLBACK_DIR"
    echo "Rollback completed cleanly." >&2
  else
    echo "Warning: rollback encountered errors; durable backup retained at ${ROLLBACK_DIR}" >&2
  fi
  return "$rc"
}

if [[ "$ROLLBACK_ONLY" == "true" ]]; then
  restore_from_durable_backup
  exit $?
fi

# Recover cleanly if a previous cutover was interrupted by an untrappable signal (e.g. SIGKILL/power loss).
if sudo test -f "$ROLLBACK_META"; then
  echo "Detected interrupted prior installation at ${ROLLBACK_DIR}; restoring previous state first..." >&2
  restore_from_durable_backup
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

check_no_plaintext_secrets() {
  if sudo test -f "$CONFIG_FILE"; then
    if sudo grep -Eq '^[[:space:]]*(bot_token|master_pin)[[:space:]]*=' "$CONFIG_FILE"; then
      echo "Error: legacy plaintext secrets detected in ${CONFIG_FILE}." >&2
      echo "Move bot_token and master_pin into ${ENV_FILE} (mode 0600) and remove them from ${CONFIG_FILE} before upgrading." >&2
      return 1
    fi
  fi
  return 0
}

echo "Staging autobuddy release..."
stage_release

# Fast preflight BEFORE stopping any active service or modifying files.
if ! check_no_plaintext_secrets; then
  echo "Existing installation was NOT modified." >&2
  exit 1
fi

sudo mkdir -p "$CONFIG_DIR" /var/lib/autobuddy

if ! sudo test -f "$CONFIG_FILE"; then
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

if ! sudo test -f "$ENV_FILE"; then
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

# Quiesce any running legacy autobuddy daemon BEFORE validating migrated config so an old
# daemon cannot rewrite plaintext secrets back into autobuddy.toml after validation passes.
if systemctl is-active --quiet autobuddy 2>/dev/null; then
  WAS_ACTIVE=true
  echo "Stopping active autobuddy service before validation and cutover..."
  sudo systemctl stop autobuddy
fi

restart_if_quiesced() {
  if [[ "$WAS_ACTIVE" == "true" && "$CUTOVER_STARTED" == "false" ]]; then
    echo "Restarting previously active autobuddy service after pre-cutover abort..." >&2
    sudo systemctl start autobuddy || true
  fi
}

trap 'restart_if_quiesced; cleanup; exit 130' INT TERM

# Re-check after quiescing the old writer, then validate staged binary + config + env.
if ! check_no_plaintext_secrets; then
  echo "Old daemon wrote plaintext secrets to ${CONFIG_FILE} before stopping; remove them and re-run." >&2
  restart_if_quiesced
  exit 1
fi

echo "Validating staged binary and configuration (pure data env-file parse, no shell eval)..."
if ! sudo "$STAGED_BIN" validate --config "$CONFIG_FILE" --env-file "$ENV_FILE" --require-telegram; then
  restart_if_quiesced
  exit 1
fi

# Persist a durable recovery record on disk BEFORE mutating system files so even an
# untrappable interruption (SIGKILL or power loss) can be rolled back cleanly on the next run.
echo "Recording durable rollback snapshot at ${ROLLBACK_DIR}..."
sudo rm -rf "$ROLLBACK_DIR"
sudo install -d -m 0700 "$ROLLBACK_DIR"

OLD_BIN_KIND="none"
OLD_BIN_LINK=""
if sudo test -L "$INSTALL_BIN"; then
  OLD_BIN_KIND="symlink"
  OLD_BIN_LINK="$(sudo readlink "$INSTALL_BIN")"
elif sudo test -f "$INSTALL_BIN"; then
  OLD_BIN_KIND="file"
  sudo cp -p "$INSTALL_BIN" "${ROLLBACK_DIR}/autobuddy"
fi

OLD_UNIT_KIND="none"
OLD_UNIT_LINK=""
if sudo test -L "$SERVICE_FILE"; then
  OLD_UNIT_KIND="symlink"
  OLD_UNIT_LINK="$(sudo readlink "$SERVICE_FILE")"
elif sudo test -f "$SERVICE_FILE"; then
  OLD_UNIT_KIND="file"
  sudo cp -p "$SERVICE_FILE" "${ROLLBACK_DIR}/autobuddy.service"
fi

sudo tee "${ROLLBACK_META}.tmp" > /dev/null <<EOF
OLD_BIN_KIND=${OLD_BIN_KIND}
OLD_BIN_LINK=${OLD_BIN_LINK}
OLD_UNIT_KIND=${OLD_UNIT_KIND}
OLD_UNIT_LINK=${OLD_UNIT_LINK}
WAS_ACTIVE=${WAS_ACTIVE}
EOF
sudo chmod 0600 "${ROLLBACK_META}.tmp"
sudo mv -f "${ROLLBACK_META}.tmp" "$ROLLBACK_META"
sync

CUTOVER_STARTED=true
trap 'restore_from_durable_backup || true; cleanup; exit 130' INT TERM

# Cutover order: install unit file + reload systemd BEFORE replacing the binary so
# systemd never holds the old loaded unit (missing EnvironmentFile=) with the new binary.
echo "Installing validated systemd unit and binary..."
activate_install() {
  sudo install -m 0644 "$STAGED_SERVICE" "${SERVICE_FILE}.new" \
    && sudo mv -f "${SERVICE_FILE}.new" "$SERVICE_FILE" \
    && sudo systemctl daemon-reload \
    && sudo install -m 0755 "$STAGED_BIN" "${INSTALL_BIN}.new" \
    && sudo mv -f "${INSTALL_BIN}.new" "$INSTALL_BIN" \
    && sudo systemctl enable autobuddy
}

if ! activate_install; then
  sudo rm -f "${SERVICE_FILE}.new" "${INSTALL_BIN}.new"
  restore_from_durable_backup || true
  exit 1
fi

if [[ "$WAS_ACTIVE" == "true" ]]; then
  echo "Restarting autobuddy service..."
  if ! sudo systemctl start autobuddy; then
    restore_from_durable_backup || true
    exit 1
  fi
fi

# Commit transaction by clearing durable rollback snapshot.
sudo rm -rf "$ROLLBACK_DIR"
trap cleanup EXIT INT TERM

echo "Installation complete."
if [[ "$WAS_ACTIVE" == "true" ]]; then
  echo "Service restarted: sudo systemctl status autobuddy"
else
  echo "Start daemon: sudo systemctl start autobuddy"
fi
echo "Inspect logs: journalctl -u autobuddy -f"
