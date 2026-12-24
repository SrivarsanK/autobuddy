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

install_binary() {
  if [[ "$FROM_SOURCE" == "true" ]]; then
    echo "Building autobuddy from source..."
    cargo build --release --locked
    sudo install -m 0755 target/release/autobuddy "$INSTALL_BIN"
    return
  fi

  local arch target asset base_url tmp_dir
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

  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT

  echo "Downloading ${asset}..."
  curl -fsSL "${base_url}/${asset}" -o "${tmp_dir}/${asset}"
  curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmp_dir}/SHA256SUMS.txt"

  echo "Verifying SHA-256 checksum..."
  (cd "$tmp_dir" && grep " ${asset}\$" SHA256SUMS.txt | sha256sum -c -)

  tar -xzf "${tmp_dir}/${asset}" -C "$tmp_dir"
  sudo install -m 0755 "${tmp_dir}/autobuddy" "$INSTALL_BIN"
}

echo "Installing autobuddy..."
install_binary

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

  sudo install -m 0600 /dev/null "$ENV_FILE"
  sudo tee "$ENV_FILE" > /dev/null <<EOF
TELEGRAM_BOT_TOKEN=${TELEGRAM_TOKEN}
MASTER_PIN=${MASTER_PIN}
RUST_LOG=autobuddy=info
EOF
  sudo chmod 0600 "$ENV_FILE"
  echo "Wrote restricted secrets file (mode 0600) to ${ENV_FILE}"
fi

if [[ -f "autobuddy.service" ]]; then
  sudo install -m 0644 autobuddy.service "$SERVICE_FILE"
else
  curl -fsSL "https://raw.githubusercontent.com/${REPO}/main/autobuddy.service" \
    | sudo tee "$SERVICE_FILE" > /dev/null
  sudo chmod 0644 "$SERVICE_FILE"
fi

sudo systemctl daemon-reload
sudo systemctl enable autobuddy

echo "Validating installation..."
sudo sh -c 'set -a; . "$1"; set +a; exec "$2" validate --config "$3" --require-telegram' \
  _ "$ENV_FILE" "$INSTALL_BIN" "$CONFIG_FILE"

echo "Installation complete."
echo "Start daemon: sudo systemctl start autobuddy"
echo "Inspect logs: journalctl -u autobuddy -f"
