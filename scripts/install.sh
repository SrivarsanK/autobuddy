#!/usr/bin/env bash
set -euo pipefail

REPO="SrivarsanK/autobuddy"
INSTALL_BIN="/usr/local/bin/autobuddy"
CONFIG_DIR="/etc/autobuddy"
CONFIG_FILE="${CONFIG_DIR}/autobuddy.toml"
ENV_FILE="${CONFIG_DIR}/autobuddy.env"
SERVICE_FILE="/etc/systemd/system/autobuddy.service"
DROPIN_DIR="/etc/systemd/system/autobuddy.service.d"
MIGRATED_DROPIN="${DROPIN_DIR}/90-migrated-env.conf"
ROLLBACK_DIR="/var/lib/autobuddy/install-rollback"
ROLLBACK_META="${ROLLBACK_DIR}/state.env"
LOCK_FILE="/var/lib/autobuddy/install.lock"
FROM_SOURCE=false
ROLLBACK_ONLY=false
VERSION="latest"
TMP_DIR=""
WAS_ACTIVE=false
OLD_ENABLE_STATE="absent"
ROLLBACK_ARMED=false
INSTALL_COMMITTED=false

cleanup_tmp() {
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}

on_exit() {
  local rc=$?
  trap - EXIT INT TERM
  if [[ "$ROLLBACK_ARMED" == "true" && "$INSTALL_COMMITTED" != "true" ]]; then
    restore_from_durable_backup || true
  fi
  cleanup_tmp
  exit "$rc"
}

on_signal() {
  trap - EXIT INT TERM
  if [[ "$ROLLBACK_ARMED" == "true" && "$INSTALL_COMMITTED" != "true" ]]; then
    restore_from_durable_backup || true
  fi
  cleanup_tmp
  exit 130
}

trap on_exit EXIT
trap on_signal INT TERM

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

if ! command -v flock >/dev/null 2>&1; then
  echo "Error: 'flock' (util-linux) is required for exclusive installation locking." >&2
  exit 1
fi

# Acquire a host-wide exclusive lock before inspecting or modifying rollback state or host
# artifacts so concurrent invocations cannot interfere with an active cutover or rollback.
sudo mkdir -p /var/lib/autobuddy
sudo sh -c 'umask 022 && [ -f "$1" ] || : > "$1"' _ "$LOCK_FILE"
exec 9<"$LOCK_FILE"
if ! flock -n 9; then
  echo "Error: another autobuddy installation or rollback is already in progress." >&2
  exit 1
fi

write_migrated_env_dropin() {
  sudo install -d -m 0755 "$DROPIN_DIR" || return 1
  sudo tee "${MIGRATED_DROPIN}.tmp" > /dev/null <<EOF || return 1
[Service]
EnvironmentFile=-${ENV_FILE}
EOF
  sudo chmod 0644 "${MIGRATED_DROPIN}.tmp" || return 1
  sudo mv -f "${MIGRATED_DROPIN}.tmp" "$MIGRATED_DROPIN" || return 1
}

restore_from_durable_backup() {
  local rc=0
  if ! sudo test -f "$ROLLBACK_META"; then
    echo "No durable rollback record found at ${ROLLBACK_META}." >&2
    return 1
  fi

  local meta_content
  if ! meta_content="$(sudo cat "$ROLLBACK_META")"; then
    echo "Error: failed to read durable rollback metadata at ${ROLLBACK_META}; aborting rollback without modifying installed files." >&2
    return 1
  fi

  local old_bin_kind="" old_bin_link="" old_unit_kind="" old_unit_link="" old_was_active="" old_enable_state=""
  local has_bin_kind=false has_unit_kind=false has_was_active=false has_enable_state=false
  while IFS='=' read -r key val; do
    case "$key" in
      OLD_BIN_KIND) old_bin_kind="$val"; has_bin_kind=true ;;
      OLD_BIN_LINK) old_bin_link="$val" ;;
      OLD_UNIT_KIND) old_unit_kind="$val"; has_unit_kind=true ;;
      OLD_UNIT_LINK) old_unit_link="$val" ;;
      WAS_ACTIVE) old_was_active="$val"; has_was_active=true ;;
      OLD_ENABLE_STATE) old_enable_state="$val"; has_enable_state=true ;;
    esac
  done <<< "$meta_content"

  # Validate metadata completeness and backup integrity BEFORE modifying any installed artifact.
  if [[ "$has_bin_kind" != "true" || "$has_unit_kind" != "true" || "$has_was_active" != "true" || "$has_enable_state" != "true" ]]; then
    echo "Error: incomplete rollback metadata at ${ROLLBACK_META}; aborting rollback." >&2
    return 1
  fi
  case "$old_bin_kind" in
    none) ;;
    symlink)
      if [[ -z "$old_bin_link" ]]; then
        echo "Error: missing OLD_BIN_LINK in ${ROLLBACK_META}; aborting rollback." >&2
        return 1
      fi
      ;;
    file)
      if ! sudo test -f "${ROLLBACK_DIR}/autobuddy"; then
        echo "Error: missing backup binary at ${ROLLBACK_DIR}/autobuddy; aborting rollback." >&2
        return 1
      fi
      ;;
    *)
      echo "Error: invalid OLD_BIN_KIND='${old_bin_kind}' in ${ROLLBACK_META}; aborting rollback." >&2
      return 1
      ;;
  esac
  case "$old_unit_kind" in
    none) ;;
    symlink)
      if [[ -z "$old_unit_link" ]]; then
        echo "Error: missing OLD_UNIT_LINK in ${ROLLBACK_META}; aborting rollback." >&2
        return 1
      fi
      ;;
    file)
      if ! sudo test -f "${ROLLBACK_DIR}/autobuddy.service"; then
        echo "Error: missing backup unit at ${ROLLBACK_DIR}/autobuddy.service; aborting rollback." >&2
        return 1
      fi
      ;;
    *)
      echo "Error: invalid OLD_UNIT_KIND='${old_unit_kind}' in ${ROLLBACK_META}; aborting rollback." >&2
      return 1
      ;;
  esac
  case "$old_was_active" in
    true|false) ;;
    *)
      echo "Error: invalid WAS_ACTIVE='${old_was_active}' in ${ROLLBACK_META}; aborting rollback." >&2
      return 1
      ;;
  esac
  case "$old_enable_state" in
    enabled|enabled-runtime|disabled|static|indirect|linked|linked-runtime|masked|masked-runtime|alias|generated|transient|absent) ;;
    *)
      echo "Error: invalid OLD_ENABLE_STATE='${old_enable_state}' in ${ROLLBACK_META}; aborting rollback." >&2
      return 1
      ;;
  esac

  echo "Rolling back autobuddy installation from durable record ${ROLLBACK_DIR}..." >&2

  # Stop any currently running or activating replacement daemon before restoring predecessor
  # files so `systemctl start` below actually launches the restored binary and unit.
  case "$(systemctl show -p ActiveState --value autobuddy 2>/dev/null || true)" in
    active|activating|reloading|refreshing|deactivating)
      if ! sudo systemctl stop autobuddy; then
        echo "Error: failed to stop running autobuddy service before rollback; aborting." >&2
        return 1
      fi
      ;;
  esac

  # Remove any persistent boot-start enablement introduced by cutover BEFORE restoring
  # `$SERVICE_FILE`, so `systemctl disable` can never remove a restored `linked` or `masked`
  # unit symlink (even across repeated `--rollback` runs). If `disable` fails, abort BEFORE
  # restoring `$SERVICE_FILE` so a restored mask cannot hide unfinished link cleanup on retry.
  local cur_enable_state
  cur_enable_state="$(systemctl is-enabled autobuddy 2>/dev/null || true)"
  if [[ "$old_enable_state" != "enabled" && "$cur_enable_state" == "enabled" ]]; then
    if ! sudo systemctl disable autobuddy >/dev/null 2>&1; then
      echo "Error: failed to remove cutover boot-start enablement for autobuddy; aborting rollback before restoring unit so retry can finish cleanup. Service remains stopped; resolve the systemctl error and re-run '$0 --rollback'." >&2
      return 1
    fi
  fi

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

  # Ensure a restored legacy unit without `EnvironmentFile=` receives migrated credentials
  # from `autobuddy.env` via a systemd drop-in, without ever restoring plaintext secrets to TOML.
  if [[ "$rc" -eq 0 && "$old_unit_kind" != "none" && "$old_unit_link" != "/dev/null" ]] \
    && sudo test -f "$SERVICE_FILE" \
    && sudo test -f "$ENV_FILE" \
    && ! sudo grep -Eq '^[[:space:]]*EnvironmentFile=.*autobuddy\.env' "$SERVICE_FILE"; then
    if ! write_migrated_env_dropin; then
      echo "Error: failed to write legacy EnvironmentFile drop-in ${MIGRATED_DROPIN}" >&2
      rc=1
    fi
  elif [[ "$old_unit_kind" == "none" || "$old_unit_link" == "/dev/null" ]]; then
    sudo rm -f "$MIGRATED_DROPIN" || true
    sudo rmdir "$DROPIN_DIR" 2>/dev/null || true
  fi

  if ! sudo systemctl daemon-reload; then
    echo "Error: failed to reload systemd during rollback" >&2
    rc=1
  fi

  # Restore prior enablement scope without touching already-restored linked/disabled/masked units.
  case "$old_enable_state" in
    enabled)
      if ! sudo systemctl enable autobuddy >/dev/null 2>&1; then
        echo "Error: failed to restore enabled state for autobuddy during rollback" >&2
        rc=1
      fi
      ;;
    enabled-runtime)
      if ! sudo systemctl enable --runtime autobuddy >/dev/null 2>&1; then
        echo "Error: failed to restore runtime-only enabled state for autobuddy during rollback" >&2
        rc=1
      fi
      ;;
    *)
      if [[ "$(systemctl is-enabled autobuddy 2>/dev/null || true)" == "enabled" ]]; then
        echo "Error: autobuddy remains persistently enabled after rollback (expected '${old_enable_state}')" >&2
        rc=1
      fi
      ;;
  esac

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

  sudo rm -f "${SERVICE_FILE}.new" "${INSTALL_BIN}.new" "${SERVICE_FILE}.rollback" "${INSTALL_BIN}.rollback" "${MIGRATED_DROPIN}.tmp"

  if [[ "$rc" -eq 0 && "$old_was_active" == "true" && "$old_unit_link" != "/dev/null" ]]; then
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

# Persist a durable recovery record (including active and enabled service state) BEFORE
# stopping the running daemon or modifying installed artifacts, so even SIGKILL right after
# stop preserves the obligation to restore the monitor on the next run.
echo "Recording durable rollback snapshot at ${ROLLBACK_DIR}..."
case "$(systemctl show -p ActiveState --value autobuddy 2>/dev/null || true)" in
  active|activating|reloading|refreshing)
    WAS_ACTIVE=true
    ;;
esac
RAW_ENABLE_STATE="$(systemctl is-enabled autobuddy 2>/dev/null || true)"
case "$RAW_ENABLE_STATE" in
  enabled|enabled-runtime|disabled|static|indirect|linked|linked-runtime|masked|masked-runtime|alias|generated|transient)
    OLD_ENABLE_STATE="$RAW_ENABLE_STATE"
    ;;
  *)
    OLD_ENABLE_STATE="absent"
    ;;
esac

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
OLD_ENABLE_STATE=${OLD_ENABLE_STATE}
EOF
sudo chmod 0600 "${ROLLBACK_META}.tmp"
sudo mv -f "${ROLLBACK_META}.tmp" "$ROLLBACK_META"
sync

# Arm EXIT/INT/TERM rollback handler before quiescing the daemon so any subsequent
# ordinary failure or signal cleanly restores artifacts and restarts the service.
ROLLBACK_ARMED=true

# Quiesce any running legacy autobuddy daemon BEFORE validating migrated config so an old
# daemon cannot rewrite plaintext secrets back into autobuddy.toml after validation passes.
if [[ "$WAS_ACTIVE" == "true" ]]; then
  echo "Stopping active autobuddy service before validation and cutover..."
  sudo systemctl stop autobuddy
fi

# Re-check after quiescing the old writer, then validate staged binary + config + env.
if ! check_no_plaintext_secrets; then
  echo "Old daemon wrote plaintext secrets to ${CONFIG_FILE} before stopping; remove them and re-run." >&2
  exit 1
fi

echo "Validating staged binary and configuration (pure data env-file parse, no shell eval)..."
sudo "$STAGED_BIN" validate --config "$CONFIG_FILE" --env-file "$ENV_FILE" --require-telegram

# Cutover order: install unit file + reload systemd BEFORE replacing the binary so
# systemd never holds the old loaded unit (missing EnvironmentFile=) with the new binary.
echo "Installing validated systemd unit and binary..."
sudo install -m 0644 "$STAGED_SERVICE" "${SERVICE_FILE}.new"
sudo mv -f "${SERVICE_FILE}.new" "$SERVICE_FILE"
sudo rm -f "$MIGRATED_DROPIN"
sudo rmdir "$DROPIN_DIR" 2>/dev/null || true
sudo systemctl daemon-reload
sudo install -m 0755 "$STAGED_BIN" "${INSTALL_BIN}.new"
sudo mv -f "${INSTALL_BIN}.new" "$INSTALL_BIN"
sudo systemctl enable autobuddy

if [[ "$WAS_ACTIVE" == "true" ]]; then
  echo "Restarting autobuddy service..."
  sudo systemctl start autobuddy
fi

# Commit durably by unlinking ROLLBACK_META first so a subsequent run can NEVER mistake
# a committed installation for an interrupted cutover even if directory cleanup fails.
sudo rm -f "$ROLLBACK_META"
sync
INSTALL_COMMITTED=true
if ! sudo rm -rf "$ROLLBACK_DIR"; then
  echo "Warning: installation committed, but failed to remove backup directory ${ROLLBACK_DIR}." >&2
fi

echo "Installation complete."
if [[ "$WAS_ACTIVE" == "true" ]]; then
  echo "Service restarted: sudo systemctl status autobuddy"
else
  echo "Start daemon: sudo systemctl start autobuddy"
fi
echo "Inspect logs: journalctl -u autobuddy -f"
